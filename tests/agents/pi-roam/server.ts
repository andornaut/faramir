// Runs the agent suite's prompt in one new session, and records what it did.
//
// Pi Roam has no command that runs a prompt, so tests/agents/run.sh installs this
// plugin in a Pi of its own and starts that Pi's server with a request in the
// environment. Without one, as when the operator opens the Pi to sign in to a
// model provider, this does nothing.
//
// Each transcript entry is one JSON line in the log, tool results included: the
// collector's leak scan reads what reached the agent, not what it said.
import { appendFileSync, readFileSync, writeFileSync } from "node:fs";
import {
  BACKGROUND_CONTEXT,
  contribute,
  defineFacet,
  plugin,
  sessionOf,
  until,
} from "@earendil-works/pi-roam/v1";
import { ThisDevice } from "@earendil-works/pi-roam/v1/environments";
import { SessionModels } from "@earendil-works/pi-roam/v1/providers";
import {
  makeWorkspace,
  OneThing,
  ServerRuntime,
  Things,
} from "@earendil-works/pi-roam/v1/server";
import {
  AgentConversation,
  ROOT_MAIN,
  SessionControl,
  SessionWorkspace,
} from "@earendil-works/pi-roam/v1/sessions";

const suite = plugin("faramir-agent-suite");
const {
  FARAMIR_ROAM_PROMPT,
  FARAMIR_ROAM_TREE,
  FARAMIR_ROAM_MODEL,
  FARAMIR_ROAM_LOG,
  FARAMIR_ROAM_STATUS,
} = process.env;

const POLL_MS = 1000;
// How long the Pi's providers get to list their models after a start.
const MODEL_WAIT_MS = 60_000;
// How long a conversation may be idle without an answer before the run counts as
// failed. Between two steps of a run it can look idle for a moment.
const IDLE_MS = 30_000;

const pause = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const log = (line) => appendFileSync(FARAMIR_ROAM_LOG, `${line}\n`);

// The model is `<provider>/<id>`, spelled as pi spells it: `mistral/mistral-5-flash`.
async function choose(pi, ctx) {
  const slash = FARAMIR_ROAM_MODEL.indexOf("/");
  const provider = FARAMIR_ROAM_MODEL.slice(0, slash).toLowerCase();
  const id = FARAMIR_ROAM_MODEL.slice(slash + 1);
  const models = await ctx.get(SessionModels, { workspace: pi, agents: "new" });
  for (
    const end = Date.now() + MODEL_WAIT_MS;
    Date.now() < end;
    await pause(POLL_MS)
  ) {
    for (const rows of await models.list({}, ctx)) {
      if (rows.providerName.toLowerCase() !== provider) continue;
      if (rows.models.some(({ model }) => model === id)) {
        return { provider: rows.provider, model: id, thinking: "medium" };
      }
    }
  }
  throw new Error(
    `model not offered: ${FARAMIR_ROAM_MODEL}. Sign in to its provider in this Pi`,
  );
}

async function run(ctx) {
  const things = await ctx.get(Things, {});
  const pi = await things.pi({}, ctx);
  const device = await ctx.get(OneThing, { kind: ThisDevice.name });
  const machine = await until(device.thing, (thing) => thing !== "", ctx);
  const model = await choose(pi, ctx);
  const { workspace } = await makeWorkspace(
    things,
    SessionWorkspace,
    {
      workspace: pi,
      name: `Agent suite ${new Date().toISOString()}`,
      input: {
        model,
        location: {
          kind: "folder",
          location: { machine, folder: FARAMIR_ROAM_TREE },
        },
      },
      by: { kind: "plugin", plugin: suite.name },
    },
    ctx,
  );

  const session = sessionOf(workspace);
  const control = await ctx.get(SessionControl, { session });
  const conversation = await ctx.get(AgentConversation, {
    session,
    conversation: ROOT_MAIN,
  });
  await control.send(
    {
      text: readFileSync(FARAMIR_ROAM_PROMPT, "utf8"),
      author: { kind: "plugin", plugin: suite.name, name: "Agent suite" },
      requestId: "prompt",
    },
    ctx,
  );

  let next = 1;
  const record = async () => {
    for (;;) {
      const { items } = await conversation.entries(
        { minEntry: next, order: "ascending", limit: 100 },
        ctx,
      );
      for (const entry of items) {
        log(JSON.stringify(entry));
        next = entry.id + 1;
      }
      if (items.length < 100) return;
    }
  };
  for (let idleSince = Date.now(); ; await pause(POLL_MS)) {
    const { state, answers } = await control.answer({}, ctx);
    await record();
    if (state === "working") idleSince = Date.now();
    else if (answers.length > 0) return;
    else if (Date.now() - idleSince > IDLE_MS)
      throw new Error("the run ended without an answer");
  }
}

export default defineFacet((host) => {
  if (!FARAMIR_ROAM_PROMPT) return;
  contribute(host, suite.id("run"), (self) => {
    const runtime = self.registry(ServerRuntime);
    // A plugin reload in the same process must not start a second session.
    if (globalThis.faramirSuiteStarted) return;
    globalThis.faramirSuiteStarted = true;
    void (async () => {
      let status = 0;
      try {
        const { host: server } = await until(
          runtime,
          (value) => value !== undefined,
          BACKGROUND_CONTEXT,
        );
        await server.root(run, BACKGROUND_CONTEXT);
      } catch (error) {
        status = 1;
        log(`pi-roam: ${error?.message ?? error}`);
      }
      // run.sh stops the server once this file has something in it.
      writeFileSync(FARAMIR_ROAM_STATUS, `${status}\n`);
    })();
  });
});
