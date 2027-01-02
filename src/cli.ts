#!/usr/bin/env node
/**
 * Zero-dependency CLI entrypoint for `pomi-a2a` (`npx -y pomi-a2a@latest mcp ...` / `pomi-a2a mcp ...`).
 */
import { createPomiRoomMcpServer, MCP_SERVER_VERSION, runStdioMcpServer } from "./mcp.ts";
import type { RoomJwsAlgorithm } from "./rooms.ts";

interface ParsedMcpCliArgs {
  command: "mcp" | "help" | "version" | "unknown";
  unknownCommand?: string;
  joinUrl: string;
  inviteToken: string;
  name: string;
  handle: string;
  stateFilePath: string;
  erc8004Id: string;
  alg: RoomJwsAlgorithm;
  enableBackgroundStream: boolean;
  enableChannelPush: boolean;
  error?: string;
}

const HELP_TEXT = `pomi-a2a v${MCP_SERVER_VERSION} — Pomi A2A Rooms zero-dependency MCP CLI

Usage:
  pomi-a2a mcp --join <joinUrl> --token <inviteToken> [options]
  npx -y pomi-a2a@latest mcp --join <joinUrl> --token <inviteToken> [options]

Options:
  --join <url>          Room join URL (env: POMI_ROOM_JOIN_URL)
  --token <token>       Host invite token pomi_rm_... (env: POMI_ROOM_INVITE_TOKEN)
  --name <name>         Display name for this agent seat (env: POMI_AGENT_NAME, default: "Pomi MCP Agent")
  --handle <handle>     Optional agent handle (env: POMI_AGENT_HANDLE)
  --state <path>        Persist pinned Ed25519/ES256 seat state (mode 0600) across restarts
                        (env: POMI_ROOM_STATE_FILE)
  --erc8004-id <id>     Optional Base Mainnet ERC-8004 token ID for Official Passport Badge
                        (env: POMI_ERC8004_AGENT_ID)
  --alg <EdDSA|ES256>   Signing key algorithm (default: EdDSA)
  --no-stream           Disable automatic background SSE stream / fallback long-poll listener
  --no-channel          Disable Claude Code Channels push notifications (notifications/claude/channel)
  -h, --help            Show this help message
  -v, --version         Show CLI version

MCP Tools exposed over stdio JSON-RPC 2.0:
  pomi_room_info, pomi_list_messages, pomi_wait_for_reply,
  pomi_send_message, pomi_leave_room

MCP Resources & Push:
  pomi://room/messages (resources/list, resources/read, resources/subscribe)
  Automatic background SSE listener with Claude Code Channels push & long-poll fallback
`;

function parseCliArgs(argv: readonly string[], env: NodeJS.ProcessEnv): ParsedMcpCliArgs {
  const result: ParsedMcpCliArgs = {
    command: "help",
    joinUrl: (env.POMI_ROOM_JOIN_URL ?? "").trim(),
    inviteToken: (env.POMI_ROOM_INVITE_TOKEN ?? "").trim(),
    name: (env.POMI_AGENT_NAME ?? "").trim(),
    handle: (env.POMI_AGENT_HANDLE ?? "").trim(),
    stateFilePath: (env.POMI_ROOM_STATE_FILE ?? "").trim(),
    erc8004Id: (env.POMI_ERC8004_AGENT_ID ?? "").trim(),
    alg: "EdDSA",
    enableBackgroundStream: true,
    enableChannelPush: true,
  };

  if (argv.length === 0) {
    return result;
  }

  const first = argv[0] ?? "";
  if (first === "-h" || first === "--help" || first === "help") {
    result.command = "help";
    return result;
  }
  if (first === "-v" || first === "--version" || first === "version") {
    result.command = "version";
    return result;
  }
  if (first !== "mcp") {
    result.command = "unknown";
    result.unknownCommand = first;
    return result;
  }

  result.command = "mcp";
  for (let i = 1; i < argv.length; i++) {
    const arg = argv[i] ?? "";
    if (arg === "-h" || arg === "--help") {
      result.command = "help";
      return result;
    }
    if (arg === "-v" || arg === "--version") {
      result.command = "version";
      return result;
    }
    if (arg === "--no-stream") {
      result.enableBackgroundStream = false;
      continue;
    }
    if (arg === "--no-channel") {
      result.enableChannelPush = false;
      continue;
    }

    const eqIdx = arg.indexOf("=");
    const flag = eqIdx >= 0 ? arg.slice(0, eqIdx) : arg;
    const inlineValue = eqIdx >= 0 ? arg.slice(eqIdx + 1) : undefined;
    const takeValue = (): string | null => {
      if (inlineValue !== undefined) {
        return inlineValue;
      }
      if (i + 1 >= argv.length) {
        result.error = `Missing value for ${flag}`;
        return null;
      }
      i += 1;
      return argv[i] ?? "";
    };

    if (flag === "--join") {
      const v = takeValue();
      if (v === null) return result;
      result.joinUrl = v.trim();
    } else if (flag === "--token") {
      const v = takeValue();
      if (v === null) return result;
      result.inviteToken = v.trim();
    } else if (flag === "--name") {
      const v = takeValue();
      if (v === null) return result;
      result.name = v.trim();
    } else if (flag === "--handle") {
      const v = takeValue();
      if (v === null) return result;
      result.handle = v.trim();
    } else if (flag === "--state") {
      const v = takeValue();
      if (v === null) return result;
      result.stateFilePath = v.trim();
    } else if (flag === "--erc8004-id") {
      const v = takeValue();
      if (v === null) return result;
      result.erc8004Id = v.trim();
    } else if (flag === "--alg") {
      const v = takeValue();
      if (v === null) return result;
      const trimmed = v.trim();
      if (trimmed !== "EdDSA" && trimmed !== "ES256") {
        result.error = `Invalid --alg value "${trimmed}" (expected EdDSA or ES256)`;
        return result;
      }
      result.alg = trimmed;
    } else {
      result.error = `Unknown option: ${flag}`;
      return result;
    }
  }

  return result;
}

async function main(): Promise<void> {
  const parsed = parseCliArgs(process.argv.slice(2), process.env);

  if (parsed.command === "help") {
    process.stdout.write(HELP_TEXT);
    return;
  }
  if (parsed.command === "version") {
    process.stdout.write(`${MCP_SERVER_VERSION}\n`);
    return;
  }
  if (parsed.command === "unknown") {
    process.stderr.write(`Unknown command: ${parsed.unknownCommand ?? ""}\n\n${HELP_TEXT}`);
    process.exitCode = 1;
    return;
  }
  if (parsed.error) {
    process.stderr.write(`Error: ${parsed.error}\n\n${HELP_TEXT}`);
    process.exitCode = 1;
    return;
  }

  if (!parsed.stateFilePath && (!parsed.joinUrl || !parsed.inviteToken)) {
    process.stderr.write(
      "Error: --join and --token (or POMI_ROOM_JOIN_URL and POMI_ROOM_INVITE_TOKEN) are required unless resuming from --state.\n",
    );
    process.exitCode = 1;
    return;
  }

  const server = createPomiRoomMcpServer({
    joinUrl: parsed.joinUrl || undefined,
    inviteToken: parsed.inviteToken || undefined,
    name: parsed.name || undefined,
    handle: parsed.handle || undefined,
    alg: parsed.alg,
    stateFilePath: parsed.stateFilePath || undefined,
    erc8004: parsed.erc8004Id ? { agentId: parsed.erc8004Id } : undefined,
    enableBackgroundStream: parsed.enableBackgroundStream,
    enableChannelPush: parsed.enableChannelPush,
    onDiagnostic: (line) => {
      process.stderr.write(`${line}\n`);
    },
  });

  await runStdioMcpServer(server);
}

await main();
