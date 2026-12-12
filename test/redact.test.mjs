import test from "node:test"
import assert from "node:assert/strict"
import { spawnSync } from "node:child_process"

import plugin from "../dist/index.js"

const AWS = "AKIAIOSFODNN7EXAMPLE"
const GH = "ghp_" + "a".repeat(36)
const OPENAI = "sk-proj-" + "a".repeat(40)

const TOKEN_RE = /\[REDACTED:[a-z0-9-]+:[0-9a-f]{12}\]/

async function setUp() {
  const hooks = new Map()
  const ctx = {
    session: {
      hook(name, cb) {
        hooks.set(name, cb)
        return Promise.resolve()
      },
    },
    tool: {
      hook(name, cb) {
        hooks.set(name, cb)
        return Promise.resolve()
      },
    },
  }
  await plugin.setup(ctx)
  return hooks
}

test("registers the prompt, context and execute.before hooks", async () => {
  const hooks = await setUp()
  assert.deepEqual([...hooks.keys()].sort(), ["context", "execute.before", "prompt"])
})

test("prompt hook redacts an AWS access key", async () => {
  const hooks = await setUp()
  const event = { prompt: { text: `deploy with ${AWS} now` } }
  hooks.get("prompt")(event)
  assert.match(event.prompt.text, TOKEN_RE)
  assert.ok(!event.prompt.text.includes(AWS))
})

test("prompt hook redacts a password assignment", async () => {
  const hooks = await setUp()
  const event = { prompt: { text: "password: hunter2secret" } }
  hooks.get("prompt")(event)
  assert.match(event.prompt.text, /^password: \[REDACTED:credential:[0-9a-f]{12}\]$/)
})

test("the same secret always yields the same token", async () => {
  const hooks = await setUp()
  const first = { prompt: { text: `key ${AWS}` } }
  const second = { prompt: { text: `again ${AWS}` } }
  hooks.get("prompt")(first)
  hooks.get("prompt")(second)
  assert.equal(first.prompt.text.match(TOKEN_RE)[0], second.prompt.text.match(TOKEN_RE)[0])
})

test("context hook redacts system, messages and tool definitions", async () => {
  const hooks = await setUp()
  const event = {
    system: [{ type: "text", text: `openai key ${OPENAI}` }],
    messages: [{ parts: [{ type: "text", text: `github token ${GH}` }] }],
    tools: { read: { description: "read a file", input: {} } },
  }
  hooks.get("context")(event)
  assert.ok(!event.system[0].text.includes(OPENAI))
  assert.ok(!event.messages[0].parts[0].text.includes(GH))
  assert.equal(event.tools.read.description, "read a file")
})

test("context hook leaves plain text untouched", async () => {
  const hooks = await setUp()
  const event = {
    system: [],
    messages: [{ parts: [{ type: "text", text: "hello world" }] }],
    tools: {},
  }
  hooks.get("context")(event)
  assert.equal(event.messages[0].parts[0].text, "hello world")
})

test("execute.before rehydrates a nested object input", async () => {
  const hooks = await setUp()
  const prompt = { prompt: { text: `token ${AWS}` } }
  hooks.get("prompt")(prompt)
  const token = prompt.prompt.text.match(TOKEN_RE)[0]

  const event = { input: { command: `export KEY=${token}` } }
  hooks.get("execute.before")(event)
  assert.ok(event.input.command.includes(AWS))
  assert.ok(!event.input.command.includes(token))
})

test("execute.before rehydrates a string input", async () => {
  const hooks = await setUp()
  const prompt = { prompt: { text: `token ${AWS}` } }
  hooks.get("prompt")(prompt)
  const token = prompt.prompt.text.match(TOKEN_RE)[0]

  const event = { input: `curl -H "Authorization: ${token}"` }
  hooks.get("execute.before")(event)
  assert.ok(event.input.includes(AWS))
  assert.ok(!event.input.includes(token))
})

test("opaque data URIs are never corrupted", async () => {
  const hooks = await setUp()
  const opaque = `data:image/png;base64,${AWS}`
  const event = { messages: [{ parts: [{ type: "text", text: opaque }] }] }
  hooks.get("context")(event)
  assert.equal(event.messages[0].parts[0].text, opaque)
})

test("redaction is idempotent", async () => {
  const hooks = await setUp()
  const event = { prompt: { text: `use ${AWS}` } }
  hooks.get("prompt")(event)
  const once = event.prompt.text
  hooks.get("prompt")(event)
  assert.equal(event.prompt.text, once)
})

const STRIPE = "zebra9x7q2w5e8r1t" // no vendor shape, no keyword in the name

test("env vars ending in KEY are seeded and redacted anywhere", async () => {
  process.env.STRIPE_KEY = STRIPE
  try {
    const hooks = await setUp()
    const event = {
      system: [],
      messages: [{ parts: [{ type: "text", text: `output: STRIPE_KEY=${STRIPE}` }] }],
      tools: {},
    }
    hooks.get("context")(event)
    const text = event.messages[0].parts[0].text
    assert.match(text, /\[REDACTED:env-stripe-key:[0-9a-f]{12}\]/)
    assert.ok(!text.includes(STRIPE))
  } finally {
    delete process.env.STRIPE_KEY
  }
})

test("seeded env secret rehydrates through tool input", async () => {
  process.env.STRIPE_KEY = STRIPE
  try {
    const hooks = await setUp()
    const promptEvent = { prompt: { text: `check STRIPE_KEY=${STRIPE}` } }
    hooks.get("prompt")(promptEvent)
    const token = promptEvent.prompt.text.match(TOKEN_RE)[0]

    const toolEvent = { input: { command: `curl -H "Authorization: ${token}"` } }
    hooks.get("execute.before")(toolEvent)
    assert.ok(toolEvent.input.command.includes(STRIPE))
    assert.ok(!toolEvent.input.command.includes(token))
  } finally {
    delete process.env.STRIPE_KEY
  }
})

test("re-seeding after a restart restores rehydration of old placeholders", async () => {
  process.env.STRIPE_KEY = STRIPE
  try {
    // Phase one: a first service run redacts the secret into a placeholder.
    // Running the phase in a child process, then rehydrating in a second one,
    // simulates the in-process vault being lost on `opencode service restart`.
    const script = new URL("./fixtures/restart-phase.mjs", import.meta.url).pathname
    const phaseOne = spawnSync(process.execPath, [script, "capture"], {
      env: { ...process.env, STRIPE_KEY: STRIPE },
    })
    assert.equal(phaseOne.status, 0, phaseOne.stderr?.toString())
    const token = phaseOne.stdout.toString().trim()
    assert.match(token, TOKEN_RE)

    // Phase two: a fresh process (empty vault) re-seeds from the environment.
    const phaseTwo = spawnSync(process.execPath, [script, "rehydrate"], {
      env: { ...process.env, STRIPE_KEY: STRIPE },
      input: token,
    })
    assert.equal(phaseTwo.status, 0, phaseTwo.stderr?.toString())
    assert.ok(phaseTwo.stdout.toString().includes(STRIPE))
  } finally {
    delete process.env.STRIPE_KEY
  }
})

test("*KEY values shorter than 8 characters are not seeded", async () => {
  process.env.SHORT_KEY = "tiny"
  try {
    const hooks = await setUp()
    const event = {
      system: [],
      messages: [{ parts: [{ type: "text", text: `output: SHORT_KEY=tiny` }] }],
      tools: {},
    }
    hooks.get("context")(event)
    assert.equal(event.messages[0].parts[0].text, "output: SHORT_KEY=tiny")
  } finally {
    delete process.env.SHORT_KEY
  }
})

async function withEnv(vars, fn) {
  const previous = new Map()
  for (const [key, value] of Object.entries(vars)) {
    previous.set(key, Object.hasOwn(process.env, key) ? process.env[key] : undefined)
    delete process.env[key]
    if (value !== undefined) process.env[key] = value
  }
  try {
    return await fn()
  } finally {
    for (const [key, value] of previous) {
      if (value === undefined) delete process.env[key]
      else process.env[key] = value
    }
  }
}

test("credential rule redacts value when value matches or substrings key name", async () => {
  const hooks = await setUp()
  const cases = [
    { input: 'password = "password"', pattern: /^password = "\[REDACTED:credential:[0-9a-f]{12}\]"$/ },
    { input: "secret: secret", pattern: /^secret: \[REDACTED:credential:[0-9a-f]{12}\]$/ },
    { input: 'private_key = "private"', pattern: /^private_key = "\[REDACTED:credential:[0-9a-f]{12}\]"$/ },
  ]
  for (const { input, pattern } of cases) {
    const promptEvent = { prompt: { text: input } }
    hooks.get("prompt")(promptEvent)
    assert.match(promptEvent.prompt.text, pattern)

    const toolEvent = { input: { command: promptEvent.prompt.text } }
    hooks.get("execute.before")(toolEvent)
    assert.equal(toolEvent.input.command, input)
  }
})

test("anthropic keys are tagged as anthropic-key rather than openai-key", async () => {
  const hooks = await setUp()
  const anthropic = "sk-ant-" + "a".repeat(40)
  const promptEvent = { prompt: { text: `anthropic ${anthropic} and openai ${OPENAI}` } }
  hooks.get("prompt")(promptEvent)

  assert.match(promptEvent.prompt.text, /\[REDACTED:anthropic-key:[0-9a-f]{12}\]/)
  assert.match(promptEvent.prompt.text, /\[REDACTED:openai-key:[0-9a-f]{12}\]/)
  assert.ok(!promptEvent.prompt.text.includes(anthropic))
  assert.ok(!promptEvent.prompt.text.includes(OPENAI))

  const toolEvent = { input: { command: promptEvent.prompt.text } }
  hooks.get("execute.before")(toolEvent)
  assert.equal(toolEvent.input.command, `anthropic ${anthropic} and openai ${OPENAI}`)
})

test("env vars ending in TOKEN, SECRET, PASSWORD, and PASSWD are seeded and redacted", async () => {
  const vars = {
    TEST_GITHUB_TOKEN: "v1tok_9x7q2w5e8r1t",
    TEST_AUTH_SECRET: "authsec_4m8n2b6v9c1x",
    TEST_DATABASE_PASSWORD: "dbpass_7z3y5x9w2q4e",
    TEST_DB_PASSWD: "passwd_6k1j8h3g5f2d",
  }
  await withEnv(vars, async () => {
    const hooks = await setUp()
    const expectedRules = [
      [vars.TEST_GITHUB_TOKEN, "env-test-github-token"],
      [vars.TEST_AUTH_SECRET, "env-test-auth-secret"],
      [vars.TEST_DATABASE_PASSWORD, "env-test-database-password"],
      [vars.TEST_DB_PASSWD, "env-test-db-passwd"],
    ]
    for (const [secret, ruleName] of expectedRules) {
      const promptEvent = { prompt: { text: `leaked ${secret} in stdout` } }
      hooks.get("prompt")(promptEvent)
      assert.match(promptEvent.prompt.text, new RegExp(`^leaked \\[REDACTED:${ruleName}:[0-9a-f]{12}\\] in stdout$`))
      assert.ok(!promptEvent.prompt.text.includes(secret))

      const toolEvent = { input: { command: promptEvent.prompt.text } }
      hooks.get("execute.before")(toolEvent)
      assert.equal(toolEvent.input.command, `leaked ${secret} in stdout`)
    }
  })
})

test("seeded env vars match longest-first when one value is a substring of another", async () => {
  const shortVal = "sharedsec99"
  const longVal = "prefix-sharedsec99-suffix"
  await withEnv(
    {
      TEST_SHORT_TOKEN: shortVal,
      TEST_LONG_TOKEN: longVal,
    },
    async () => {
      const hooks = await setUp()
      const original = `pair: ${longVal} and ${shortVal}`
      const promptEvent = { prompt: { text: original } }
      hooks.get("prompt")(promptEvent)

      assert.match(
        promptEvent.prompt.text,
        /^pair: \[REDACTED:env-test-long-token:[0-9a-f]{12}\] and \[REDACTED:env-test-short-token:[0-9a-f]{12}\]$/,
      )
      assert.ok(!promptEvent.prompt.text.includes("prefix-"))
      assert.ok(!promptEvent.prompt.text.includes("-suffix"))
      assert.ok(!promptEvent.prompt.text.includes(shortVal))

      const toolEvent = { input: { command: promptEvent.prompt.text } }
      hooks.get("execute.before")(toolEvent)
      assert.equal(toolEvent.input.command, original)
    },
  )
})

test("non-secret env vars like public keys and filesystem paths are not seeded", async () => {
  const pubKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestPublicKey"
  const tlsPath = "/etc/ssl/private/test-server.key"
  const sshPath = "~/.ssh/id_ed25519"
  const b64Secret = "/aB3+cD4eF5gH6iJ7kL8="
  await withEnv(
    {
      TEST_SSH_PUBLIC_KEY: pubKey,
      TEST_TLS_KEY: tlsPath,
      TEST_SSH_KEY: sshPath,
      TEST_B64_SECRET: b64Secret,
    },
    async () => {
      const hooks = await setUp()
      const event = {
        system: [],
        messages: [
          {
            parts: [
              {
                type: "text",
                text: `pub=${pubKey} tls=${tlsPath} ssh=${sshPath} b64=${b64Secret}`,
              },
            ],
          },
        ],
        tools: {},
      }
      hooks.get("context")(event)
      const text = event.messages[0].parts[0].text
      assert.ok(text.includes(`pub=${pubKey}`))
      assert.ok(text.includes(`tls=${tlsPath}`))
      assert.ok(text.includes(`ssh=${sshPath}`))
      assert.match(text, /b64=\[REDACTED:env-test-b64-secret:[0-9a-f]{12}\]/)
      assert.ok(!text.includes(b64Secret))
    },
  )
})
