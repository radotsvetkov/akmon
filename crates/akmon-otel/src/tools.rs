//! Grouping of the spans that describe one tool execution.
//!
//! An agent framework, an MCP client and an MCP server may each record a span for
//! the same call. Counting all of them would overstate how often the agent acted,
//! so nested duplicates become one tool call that lists every source span id.

use crate::calls::{failure, tool_attr};
use crate::content::read_tool_value;
use crate::json_text::is_fragment_of;
use crate::otlp::NormalizedSpan;
use crate::semconv::{self, Operation};
use crate::spans::{SpanRole, SpanTimes};
use crate::value::AnyValue;
use std::collections::HashMap;

/// How many ancestors are searched for an outer span of the same call.
const MAX_ANCESTORS: usize = 64;
/// Most spans merged into one tool call.
const MAX_GROUP: usize = 64;

/// A span that produces an event, with its classification and times.
pub(crate) struct Emitting<'a> {
    pub(crate) span: &'a NormalizedSpan,
    pub(crate) op: Operation,
    pub(crate) times: SpanTimes,
}

/// One call: a provider span, or the spans that describe one tool execution.
pub(crate) struct Call<'a> {
    /// The spans, outermost first.
    pub(crate) spans: Vec<Emitting<'a>>,
    /// The span id of the tool call this one ran inside, when that is a call of its
    /// own. Nested calls that are not merged stay related through it.
    pub(crate) enclosing_tool: Option<String>,
}

/// Groups `emitting` (already in event order) into calls. Provider calls are always
/// alone. Calls keep the order of their outermost span.
///
/// A tool span may be another record of the tool span around it when they name the
/// same tool (or one of them names none) and
///
/// - share a tool call id and one is an ancestor of the other, with no model call
///   or agent in between; or
/// - share a tool call id, and the inner one is an MCP span that lies within the
///   outer one's time range (trace context was not propagated to the server); or
/// - are direct parent and child, and not both carry a call id.
///
/// Merging must never lose a call, so it needs more than that. Every span of a group
/// is nested in the previous one: when a span encloses several candidates they are
/// separate executions, and none of them is merged into it. And no two spans of a
/// group may contradict each other in name, call id, arguments, result or outcome. A
/// span that fails either test stays a call of its own.
///
/// A repeated call id that is not nested is a retry and stays a separate call.
pub(crate) fn group_calls<'a>(
    emitting: Vec<Emitting<'a>>,
    roles: &HashMap<&'a str, (&'a NormalizedSpan, SpanRole)>,
) -> Vec<Call<'a>> {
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
                .then(|| enclosing_same_call(e.span, roles))
                .flatten()
                .and_then(|id| positions.get(id).copied())
        })
        .collect();
    // First the spans without a link, then the siblings that now share an outer span.
    link_contained_in_time(&emitting, &mut outer, false);
    link_contained_in_time(&emitting, &mut outer, true);

    let mut slots: Vec<Option<Emitting<'a>>> = emitting.into_iter().map(Some).collect();
    chains(&slots, &outer)
        .into_iter()
        .map(|chain| {
            let spans: Vec<Emitting<'a>> = chain
                .into_iter()
                .filter_map(|i| slots.get_mut(i).and_then(Option::take))
                .collect();
            let enclosing_tool = spans
                .first()
                .filter(|e| e.op == Operation::ExecuteTool)
                .and_then(|e| enclosing_tool(e.span, roles))
                .filter(|(outer, _)| spans.iter().all(|e| e.span.span_id != outer.span_id))
                .map(|(outer, _)| outer.span_id.clone());
            Call {
                spans,
                enclosing_tool,
            }
        })
        .collect()
}

/// Splits the proposed links (`outer[i]` encloses `i`) into chains of positions,
/// outermost first, whose members agree pairwise. Every position is in exactly one
/// chain, and the chains are ordered by their first member.
fn chains(calls: &[Option<Emitting<'_>>], outer: &[Option<usize>]) -> Vec<Vec<usize>> {
    let mut inner: Vec<Vec<usize>> = vec![Vec::new(); outer.len()];
    for (i, link) in outer.iter().enumerate() {
        if let Some(candidates) = link.and_then(|o| inner.get_mut(o)) {
            candidates.push(i);
        }
    }
    let only_inner = |i: usize| match inner.get(i).map(Vec::as_slice) {
        Some(&[only]) => Some(only),
        _ => None,
    };
    // A chain starts where no span encloses it unambiguously. Only the members of a
    // parent cycle have no such start; they are picked up last, in event order.
    let starts = (0..outer.len()).filter(|&i| {
        outer
            .get(i)
            .copied()
            .flatten()
            .is_none_or(|o| only_inner(o).is_none())
    });
    let mut chains: Vec<Vec<usize>> = Vec::new();
    let mut seen = vec![false; outer.len()];
    for start in starts.chain(0..outer.len()) {
        let mut chain: Vec<usize> = Vec::new();
        let mut next = Some(start);
        while let Some(i) = next {
            if std::mem::replace(seen.get_mut(i).unwrap_or(&mut true), true) {
                break;
            }
            let fits = chain.len() < MAX_GROUP
                && chain.iter().all(|&member| {
                    let span = |i: usize| calls.get(i).and_then(Option::as_ref).map(|e| e.span);
                    matches!((span(member), span(i)), (Some(a), Some(b)) if agree(a, b))
                });
            if !fits {
                chains.push(std::mem::take(&mut chain));
            }
            chain.push(i);
            next = only_inner(i);
        }
        chains.push(chain);
    }
    chains.retain(|chain| !chain.is_empty());
    chains.sort_by_key(|chain| chain.first().copied());
    chains
}

/// The nearest tool span around `span` and how many levels up it is. A model call or
/// an agent in between ends the search: the inner tool is then a new call.
fn enclosing_tool<'a>(
    span: &NormalizedSpan,
    roles: &HashMap<&'a str, (&'a NormalizedSpan, SpanRole)>,
) -> Option<(&'a NormalizedSpan, usize)> {
    let mut parent = span.parent_span_id.as_str();
    for distance in 0..MAX_ANCESTORS {
        let (ancestor, role) = roles.get(parent)?;
        match role {
            SpanRole::Known(Operation::ExecuteTool) => return Some((ancestor, distance)),
            SpanRole::Known(_) => return None,
            SpanRole::Unrecognised(_) | SpanRole::NotGenAi => {
                parent = ancestor.parent_span_id.as_str();
            }
        }
    }
    None
}

/// The id of the enclosing tool span, when it may record the same tool execution.
fn enclosing_same_call<'a>(
    span: &NormalizedSpan,
    roles: &HashMap<&'a str, (&'a NormalizedSpan, SpanRole)>,
) -> Option<&'a str> {
    let (ancestor, distance) = enclosing_tool(span, roles)?;
    let same_call = match (call_id(span), call_id(ancestor)) {
        (Some(a), Some(b)) => a == b,
        _ => distance == 0 && same_name(span, ancestor),
    };
    (same_call && agree(ancestor, span)).then_some(ancestor.span_id.as_str())
}

/// Links MCP spans to the innermost span with the same call id that encloses them in
/// time. With `siblings`, this is done among the spans that share an outer span (the
/// server's trace context skipped the client span); otherwise among the unlinked ones.
fn link_contained_in_time(emitting: &[Emitting<'_>], outer: &mut [Option<usize>], siblings: bool) {
    let mut by_call: HashMap<(Option<usize>, &str), Vec<usize>> = HashMap::new();
    for (i, call) in emitting.iter().enumerate() {
        let link = outer.get(i).copied().flatten();
        if call.op == Operation::ExecuteTool && link.is_some() == siblings {
            if let Some(id) = call_id(call.span) {
                by_call.entry((link, id)).or_default().push(i);
            }
        }
    }
    for mut same in by_call.into_values() {
        same.sort_by_key(|&i| {
            emitting
                .get(i)
                .map(|e| (e.times.start, std::cmp::Reverse(e.times.end), i))
        });
        // The spans still open at the start of the next one, outermost first.
        let mut open: Vec<usize> = Vec::new();
        for i in same {
            let Some(small) = emitting.get(i) else {
                continue;
            };
            let end = |i: usize| emitting.get(i).map(|e| e.times.end);
            while open.last().is_some_and(|&o| end(o) < Some(small.times.end)) {
                open.pop();
            }
            if let Some(&o) = open.last() {
                let same_call = small.span.attributes.contains_key(semconv::MCP_METHOD_NAME)
                    && emitting
                        .get(o)
                        .is_some_and(|big| agree(big.span, small.span));
                if let Some(slot) = outer.get_mut(i).filter(|_| same_call) {
                    *slot = Some(o);
                }
            }
            open.push(i);
        }
    }
}

/// True when nothing the two spans recorded says that they are different executions.
fn agree(a: &NormalizedSpan, b: &NormalizedSpan) -> bool {
    let ids_agree = match (call_id(a), call_id(b)) {
        (Some(a), Some(b)) => a == b,
        _ => true,
    };
    ids_agree
        && names_agree(a, b)
        && !values_differ(a, b, semconv::TOOL_CALL_ARGUMENTS)
        && !values_differ(a, b, semconv::TOOL_CALL_RESULT)
        && !outcomes_differ(a, b)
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

/// Both spans recorded the attribute, with different values. A value that was cut off
/// does not contradict the whole one.
fn values_differ(a: &NormalizedSpan, b: &NormalizedSpan, key: &str) -> bool {
    let (a, b) = (tool_attr(a, key).0, tool_attr(b, key).0);
    match (read_tool_value(a).value, read_tool_value(b).value) {
        (Some(x), Some(y)) => {
            let cut = match (a.and_then(AnyValue::as_str), b.and_then(AnyValue::as_str)) {
                (Some(a), Some(b)) => is_fragment_of(a, b) || is_fragment_of(b, a),
                _ => false,
            };
            x != y && !cut
        }
        _ => false,
    }
}

/// One span failed although the other one returned a result, as with a failed attempt
/// inside a call that succeeded in the end.
fn outcomes_differ(a: &NormalizedSpan, b: &NormalizedSpan) -> bool {
    let has_result = |s: &NormalizedSpan| {
        let result = read_tool_value(tool_attr(s, semconv::TOOL_CALL_RESULT).0);
        result.value.is_some()
    };
    match (failure(a).is_some(), failure(b).is_some()) {
        (true, false) => has_result(b),
        (false, true) => has_result(a),
        _ => false,
    }
}
