# Ollama (local)

Free, offline-capable inference on your machine. No API key required.

## Setup

Install [Ollama](https://ollama.com), then:

```bash
ollama pull qwen2.5-coder:7b
# or: llama3.2, deepseek-coder-v2, etc.
```

## Akmon

```bash
akmon chat
akmon chat --model qwen2.5-coder:7b
```

If Ollama runs at another address, pass it for one run or save it:

```bash
akmon --ollama-url http://192.168.1.20:11434 chat
akmon config ollama-url set http://192.168.1.20:11434
```

## When to use

- Privacy-sensitive code
- No cloud spend
- Air-gapped or flaky networks

See also [Provider setup](../getting-started/providers.md).
