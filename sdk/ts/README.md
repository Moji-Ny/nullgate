# @nullgate/sdk

Zero-dependency TypeScript / Node.js 18+ client for the NullGate Universal AI Security, Stateful Taint Guard & FinOps Gateway.

```ts
import { NullGateClient } from "@nullgate/sdk";

const ng = new NullGateClient({
  baseUrl: "http://127.0.0.1:8080",
  apiKey: process.env.NULLGATE_API_KEY,
  defaultSession: "agent-session-1",
});

for await (const token of ng.universalChatStream({
  model: "claude-3-7-sonnet",
  messages: [{ role: "user", content: "Explain zero-trust AI gateways." }],
})) {
  process.stdout.write(token);
}
```
