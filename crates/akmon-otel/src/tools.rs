//! Grouping of the spans that describe one tool execution.
//!
//! An agent framework, an MCP client and an MCP server may each record a span for
//! the same call. Counting all of them would overstate how often the agent acted,
//! so nested duplicates become one tool call that lists every source span id.

use crate::content::read_tool_value;
use crate::otlp::NormalizedSpan;
use crate::semconv::{self, Operation};
use crate::spans::{SpanRole, SpanTimes};
use std::collections::{HashMap, HashSet};

/// How many ancestors are searched for an outer span of the same call.
const MAX_ANCESTORS: usize = 64;

/// A span that produces an event, with its classification and times.
pub(crate) struct Emitting<'a> {
    pub(crate) span: &'a NormalizedSpan,
    pub(crate) op: Operation,
    pub(crate) times: SpanTimes,
}

/// Groups `emitting` (already in event order) into calls. Each group lists its
/// outermost span first; provider calls are always alone. Groups keep the order of
/// their outermost span.
///
/// Two tool spans are the same execution when they name the same tool (or one of
/// them names none) and
///
/// - share a tool call id and one is an ancestor of the other, with no model call
///   or agent in between; or
/// - share a tool call id, and the inner one is an MCP span that lies within the
///   outer one's time range (trace context was not propagated to the server); or
/// - are direct parent and child, without contradicting call ids or arguments.
///
/// A repeated call id that is not nested is a retry and stays a separate call.
pub(crate) fn group_calls<'a>(
    emitting: Vec<Emitting<'a>>,
    roles: &HashMap<&'a str, (&'a NormalizedSpan, SpanRole)>,
) -> Vec<Vec<Emitting<'a>>> {
    let positions: HashMap<&str, usize> = emitting
        .iter()
        .enumerate()
        .filter(|(_, e)| e.op == Operation::ExecuteTool && !e.span.span_id.is_empty())
        .map(|(i, e)| (e.span.span_id.as_str(), i))
        .collect();
    let mut outer: Vec<Option<usize>> = emitting
        .iter()
        .map(|e| {
            (e.op == Operation::ExecuteTool)
                .then(|| enclosing_ancestor(e.span, roles))
                .flatten()
                .and_then(|id| positions.get(id).copied())
        })
        .collect();
    link_contained_in_time(&emitting, &mut outer);

    let roots = resolve_roots(&outer);
    let mut members: HashMap<usize, Vec<Emitting<'a>>> = HashMap::new();
    for (i, call) in emitting.into_iter().enumerate() {
        let root = roots.get(i).copied().unwrap_or(i);
        let group = members.entry(root).or_default();
        if i == root {
            group.insert(0, call);
        } else {
            group.push(call);
        }
    }
    let mut groups: Vec<(usize, Vec<Emitting<'a>>)> = members.into_iter().collect();
    groups.sort_by_key(|(root, _)| *root);
    groups.into_iter().map(|(_, group)| group).collect()
}

/// Follows the links of every span to its outermost one. Each link is walked once,
/// and a parent cycle resolves to one of its own members.
fn resolve_roots(outer: &[Option<usize>]) -> Vec<usize> {
    let mut roots: Vec<Option<usize>> = vec![None; outer.len()];
    for start in 0..outer.len() {
        let mut path = HashSet::new();
        let mut current = start;
        let root = loop {
            if let Some(known) = roots.get(current).copied().flatten() {
                break known;
            }
            if !path.insert(current) {
                break current;
            }
            match outer.get(current).copied().flatten() {
                Some(next) => current = next,
                None => break current,
            }
        };
        for i in path {
            if let Some(slot) = roots.get_mut(i) {
                *slot = Some(root);
            }
        }
    }
    roots
        .into_iter()
        .enumerate()
        .map(|(i, root)| root.unwrap_or(i))
        .collect()
}

/// The nearest ancestor span that records the same tool execution.
fn enclosing_ancestor<'a>(
    span: &NormalizedSpan,
    roles: &HashMap<&'a str, (&'a NormalizedSpan, SpanRole)>,
) -> Option<&'a str> {
    let call_id = call_id(span);
    let mut parent = span.parent_span_id.as_str();
    for distance in 0..MAX_ANCESTORS {
        let (ancestor, role) = roles.get(parent)?;
        match role {
            SpanRole::Known(Operation::ExecuteTool) => {
                let ancestor_id = self::call_id(ancestor);
                let same_call = match (call_id, ancestor_id) {
                    (Some(a), Some(b)) => a == b,
                    _ => {
                        distance == 0
                            && same_name(span, ancestor)
                            && !arguments_differ(span, ancestor)
                    }
                };
                return (same_call && names_agree(span, ancestor))
                    .then_some(ancestor.span_id.as_str());
            }
            // A model call or agent in between means the inner tool is a new call.
            SpanRole::Known(_) => return None,
            SpanRole::Unrecognised(_) | SpanRole::NotGenAi => {
                parent = ancestor.parent_span_id.as_str();
            }
        }
    }
    None
}

/// Links MCP spans to a span with the same call id that encloses them in time.
/// Call ids are not unique across agents, so contradicting arguments prevent it.
fn link_contained_in_time(emitting: &[Emitting<'_>], outer: &mut [Option<usize>]) {
    let mut by_call: HashMap<&str, Vec<usize>> = HashMap::new();
    for (i, call) in emitting.iter().enumerate() {
        if call.op == Operation::ExecuteTool && outer.get(i).copied().flatten().is_none() {
            if let Some(id) = call_id(call.span) {
                by_call.entry(id).or_default().push(i);
            }
        }
    }
    for mut same in by_call.into_values() {
        same.sort_by_key(|&i| {
            emitting
                .get(i)
                .map(|e| (e.times.start, std::cmp::Reverse(e.times.end), i))
        });
        let mut container: Option<usize> = None;
        for i in same {
            let inside = container.and_then(|c| Some((c, emitting.get(c)?, emitting.get(i)?)));
            match inside {
                Some((c, big, small))
                    if small.times.end <= big.times.end
                        && small.span.attributes.contains_key(semconv::MCP_METHOD_NAME)
                        && names_agree(big.span, small.span)
                        && !arguments_differ(big.span, small.span) =>
                {
                    if let Some(slot) = outer.get_mut(i) {
                        *slot = Some(c);
                    }
                }
                _ => container = Some(i),
            }
        }
    }
}

fn call_id(span: &NormalizedSpan) -> Option<&str> {
    span.attr_str(semconv::TOOL_CALL_ID)
        .filter(|id| !id.trim().is_empty())
}

fn tool_name(span: &NormalizedSpan) -> Option<&str> {
    span.attr_str(semconv::TOOL_NAME)
        .filter(|name| !name.trim().is_empty())
}

/// Both spans name the same tool.
fn same_name(a: &NormalizedSpan, b: &NormalizedSpan) -> bool {
    tool_name(a).is_some() && tool_name(a) == tool_name(b)
}

/// The spans do not name different tools.
fn names_agree(a: &NormalizedSpan, b: &NormalizedSpan) -> bool {
    match (tool_name(a), tool_name(b)) {
        (Some(a), Some(b)) => a == b,
        _ => true,
    }
}

/// Both spans captured arguments, and they are different (a recursive tool).
fn arguments_differ(a: &NormalizedSpan, b: &NormalizedSpan) -> bool {
    let read = |s: &NormalizedSpan| read_tool_value(s.attributes.get(semconv::TOOL_CALL_ARGUMENTS));
    matches!((read(a), read(b)), (Some(x), Some(y)) if x != y)
}
