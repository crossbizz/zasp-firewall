import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";
import Database from "better-sqlite3";
import { PrismaBetterSQLite3 } from "@prisma/adapter-better-sqlite3";
import {
  FirewallBlockedError,
  getRuntime,
  hookPrismaModule,
  protect,
  runWithContext,
  setFaultInjector,
} from "../dist/index.js";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(HERE, "../../..");
const req = createRequire(import.meta.url);
const PRISMA_BIN = req.resolve("prisma/build/index.js");
const FIXTURE_SCHEMA = path.resolve(HERE, "fixtures/prisma/schema.prisma");

function createTables(dbPath) {
  const db = new Database(dbPath);
  db.exec(`
    CREATE TABLE IF NOT EXISTS "Author" (
      "id" INTEGER NOT NULL PRIMARY KEY AUTOINCREMENT,
      "email" TEXT NOT NULL UNIQUE,
      "name" TEXT NOT NULL,
      "bio" TEXT
    );
    CREATE TABLE IF NOT EXISTS "Post" (
      "id" INTEGER NOT NULL PRIMARY KEY AUTOINCREMENT,
      "title" TEXT NOT NULL,
      "content" TEXT NOT NULL,
      "published" BOOLEAN NOT NULL DEFAULT false,
      "views" INTEGER NOT NULL DEFAULT 0,
      "authorId" INTEGER NOT NULL,
      CONSTRAINT "Post_authorId_fkey" FOREIGN KEY ("authorId") REFERENCES "Author" ("id") ON DELETE CASCADE ON UPDATE CASCADE
    );
  `);
  db.close();
}

function generateTestPrismaClient(workDir) {
  const schemaCopy = path.join(workDir, "schema.prisma");
  const outDir = path.join(workDir, "generated-client");
  fs.writeFileSync(
    path.join(workDir, "package.json"),
    JSON.stringify({ name: "zasp-prisma-test", private: true }),
    "utf8",
  );
  fs.symlinkSync(
    path.resolve(REPO_ROOT, "packages/node/node_modules"),
    path.join(workDir, "node_modules"),
    process.platform === "win32" ? "junction" : "dir",
  );
  const rawSchema = fs.readFileSync(FIXTURE_SCHEMA, "utf8");
  fs.writeFileSync(
    schemaCopy,
    rawSchema.replace("./generated-client", outDir.replace(/\\/g, "/")),
    "utf8",
  );
  const res = spawnSync(
    process.execPath,
    [PRISMA_BIN, "generate", "--schema", schemaCopy],
    {
      cwd: workDir,
      env: { ...process.env, PRISMA_HIDE_UPDATE_MESSAGE: "1" },
      encoding: "utf8",
      timeout: 60_000,
    },
  );
  assert.equal(
    res.status,
    0,
    `prisma generate failed:\nSTDOUT:\n${res.stdout}\nSTDERR:\n${res.stderr}`,
  );
  return req(path.join(outDir, "index.js"));
}

async function runOrdinaryOrmSuite(prisma, label) {
  const trickyName = "O'Reilly";
  const trickyBio = "Writes SELECT * FROM docs WHERE id = 1 OR 1=1; -- https://example.com/a?b=1&c=2";
  const trickyTitle = `Don't "DROP TABLE" posts; UNION SELECT guide`;
  const trickySearch = "SELECT";

  const ctxInputs = [
    { source: "body", path: "author.name", value: trickyName },
    { source: "body", path: "author.bio", value: trickyBio },
    { source: "body", path: "post.title", value: trickyTitle },
    { source: "query", path: "search", value: trickySearch },
    { source: "query", path: "email", value: `oreilly-${label}@example.com` },
  ];

  await runWithContext(
    { method: "POST", route: `/prisma/orm/${label}`, inputs: ctxInputs },
    async () => {
      // create
      const author = await prisma.author.create({
        data: {
          email: `oreilly-${label}@example.com`,
          name: trickyName,
          bio: trickyBio,
        },
      });
      assert.equal(author.name, trickyName);

      // createMany + nested create
      const author2 = await prisma.author.create({
        data: {
          email: `dangelo-${label}@example.com`,
          name: "D'Angelo",
          bio: "Security engineer; 'test' values",
          posts: {
            create: [
              { title: trickyTitle, content: trickyBio, published: true, views: 42 },
              { title: "Second post", content: "Regular text", published: false, views: 7 },
            ],
          },
        },
        include: { posts: true },
      });
      assert.equal(author2.posts.length, 2);

      // findUnique
      const foundUnique = await prisma.author.findUnique({
        where: { email: `oreilly-${label}@example.com` },
        select: { id: true, name: true, bio: true },
      });
      assert.equal(foundUnique?.name, trickyName);

      // findFirst with complex OR / AND / contains / startsWith / in
      const foundFirst = await prisma.post.findFirst({
        where: {
          AND: [
            { title: { contains: "DROP TABLE" } },
            {
              OR: [
                { content: { contains: trickySearch } },
                { title: { startsWith: "Don't" } },
              ],
            },
            { views: { in: [7, 42, 100] } },
          ],
        },
        include: { author: true },
      });
      assert.ok(foundFirst);
      assert.equal(foundFirst.author.name, "D'Angelo");

      // findMany with pagination (take / skip / orderBy)
      const page = await prisma.post.findMany({
        where: { published: true },
        orderBy: [{ views: "desc" }, { id: "asc" }],
        take: 10,
        skip: 0,
      });
      assert.equal(page.length, 1);

      // update
      const updated = await prisma.author.update({
        where: { id: author.id },
        data: { bio: `${trickyBio} (updated)` },
      });
      assert.ok(updated.bio?.includes("(updated)"));

      // upsert
      const upserted = await prisma.author.upsert({
        where: { email: `upsert-${label}@example.com` },
        update: { name: "Updated O'Brien" },
        create: {
          email: `upsert-${label}@example.com`,
          name: "O'Brien",
          bio: "Created via upsert",
        },
      });
      assert.equal(upserted.name, "O'Brien");

      // count, aggregate, groupBy
      const totalAuthors = await prisma.author.count();
      assert.ok(totalAuthors >= 3);

      const agg = await prisma.post.aggregate({
        _sum: { views: true },
        _avg: { views: true },
        _count: { _all: true },
      });
      assert.equal(agg._sum.views, 49);

      const grouped = await prisma.post.groupBy({
        by: ["published"],
        _count: { _all: true },
      });
      assert.equal(grouped.length, 2);

      // $transaction (array and interactive)
      const [txCount, txPosts] = await prisma.$transaction([
        prisma.author.count({ where: { name: { contains: "'" } } }),
        prisma.post.findMany({ take: 5 }),
      ]);
      assert.ok(txCount >= 3);
      assert.equal(txPosts.length, 2);

      await prisma.$transaction(async (tx) => {
        const p = await tx.post.create({
          data: {
            title: "Tx post with 'quotes'",
            content: "WHERE 1=1 OR 'a'='a'",
            published: true,
            views: 3,
            authorId: author.id,
          },
        });
        await tx.post.delete({ where: { id: p.id } });
      });

      // delete
      await prisma.author.delete({ where: { id: upserted.id } });
    },
  );
}

test("Prisma raw query methods block SQLi, allow parameterized $queryRaw, and support $extends + fail-open", async () => {
  protect();
  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), "zasp-prisma-e2e-"));
  const dbPath = path.join(workDir, "direct.db");
  const prevUrl = process.env.PRISMA_TEST_DATABASE_URL;
  process.env.PRISMA_TEST_DATABASE_URL = `file:${dbPath.replace(/\\/g, "/")}`;

  let prisma;
  try {
    createTables(dbPath);
    const prismaMod = generateTestPrismaClient(workDir);
    // Note: protect() auto-hooks @prisma/client/runtime/library.js (getPrismaClient),
    // so even a custom-output generated PrismaClient is hooked automatically!
    const { PrismaClient, Prisma } = prismaMod;
    assert.equal(
      Boolean(PrismaClient.prototype[Symbol.for("zasp.firewall.prismaClient.hooked.v1")]),
      true,
      "PrismaClient prototype must be auto-hooked via getPrismaClient",
    );
    prisma = new PrismaClient();
    await prisma.$connect();

    // Seed benign record
    await prisma.author.create({
      data: { email: "alice@example.com", name: "alice", bio: "first user" },
    });

    // 1. $queryRawUnsafe with SQL injection -> BLOCKED!
    const attack = "' OR '1'='1";
    await assert.rejects(
      () =>
        runWithContext(
          {
            method: "GET",
            route: "/authors/search",
            inputs: [{ source: "query", path: "name", value: attack }],
          },
          () =>
            prisma.$queryRawUnsafe(
              `SELECT id, name FROM "Author" WHERE name = '${attack}'`,
            ),
        ),
      (err) => err instanceof FirewallBlockedError && err.ruleId === "sql_injection",
    );

    // 2. $executeRawUnsafe with SQL injection -> BLOCKED!
    const execAttack = "alice'; DROP TABLE \"Author\"; --";
    await assert.rejects(
      () =>
        runWithContext(
          {
            method: "POST",
            route: "/authors/update",
            inputs: [{ source: "body", path: "name", value: execAttack }],
          },
          () =>
            prisma.$executeRawUnsafe(
              `UPDATE "Author" SET bio = 'x' WHERE name = '${execAttack}'`,
            ),
        ),
      (err) => err instanceof FirewallBlockedError && err.ruleId === "sql_injection",
    );

    // 3. $queryRaw tagged template with attacker strings -> ALLOWED (parameterized)!
    const taggedAttack = "'; DROP TABLE Author; --";
    const taggedRows = await runWithContext(
      {
        method: "GET",
        route: "/authors/safe",
        inputs: [
          { source: "query", path: "name", value: taggedAttack },
          { source: "query", path: "alt", value: "O'Reilly" },
        ],
      },
      () =>
        prisma.$queryRaw`SELECT id, name FROM "Author" WHERE name = ${taggedAttack} OR name = ${"O'Reilly"}`,
    );
    assert.deepEqual(taggedRows, []);

    // 3b. $executeRaw tagged template with attacker-like strings -> ALLOWED (parameterized)!
    const execCount = await runWithContext(
      {
        method: "POST",
        route: "/authors/safe-exec",
        inputs: [{ source: "body", path: "bio", value: "O'Reilly; DROP TABLE Author;--" }],
      },
      () =>
        prisma.$executeRaw`UPDATE "Author" SET bio = ${"O'Reilly; DROP TABLE Author;--"} WHERE name = ${"alice"}`,
    );
    assert.equal(execCount, 1);

    // 4. $queryRaw with unsafe Prisma.raw(userInput) -> BLOCKED!
    await assert.rejects(
      () =>
        runWithContext(
          {
            method: "GET",
            route: "/authors/raw-frag",
            inputs: [{ source: "query", path: "name", value: attack }],
          },
          () =>
            prisma.$queryRaw`SELECT id, name FROM "Author" WHERE name = '${Prisma.raw(attack)}'`,
        ),
      (err) => err instanceof FirewallBlockedError && err.ruleId === "sql_injection",
    );

    // 5. $extends extended client still blocks $queryRawUnsafe!
    const extended = prisma.$extends({
      result: {
        author: {
          displayName: {
            needs: { name: true },
            compute(a) {
              return a.name.toUpperCase();
            },
          },
        },
      },
    });
    await assert.rejects(
      () =>
        runWithContext(
          {
            method: "GET",
            route: "/authors/ext",
            inputs: [{ source: "query", path: "name", value: attack }],
          },
          () =>
            extended.$queryRawUnsafe(
              `SELECT id, name FROM "Author" WHERE name = '${attack}'`,
            ),
        ),
      (err) => err instanceof FirewallBlockedError && err.ruleId === "sql_injection",
    );

    // 6. Ordinary Prisma ORM query suite under block mode -> ZERO blocks!
    await runOrdinaryOrmSuite(prisma, "direct");

    // 7. Fault injection -> fails open!
    setFaultInjector(() => {
      throw new Error("simulated prisma core fault");
    });
    try {
      const failOpenRows = await runWithContext(
        {
          method: "GET",
          route: "/authors/fault",
          inputs: [{ source: "query", path: "name", value: attack }],
        },
        () =>
          prisma.$queryRawUnsafe(
            `SELECT id, name FROM "Author" WHERE name = '${attack}'`,
          ),
      );
      assert.ok(Array.isArray(failOpenRows));
    } finally {
      setFaultInjector(undefined);
    }
  } finally {
    await prisma?.$disconnect().catch(() => {});
    if (prevUrl === undefined) {
      delete process.env.PRISMA_TEST_DATABASE_URL;
    } else {
      process.env.PRISMA_TEST_DATABASE_URL = prevUrl;
    }
    try {
      fs.rmSync(workDir, { recursive: true, force: true, maxRetries: 3, retryDelay: 100 });
    } catch {
      // On Windows, Prisma's loaded query_engine DLL remains locked until process exit.
    }
  }
});

test("Prisma driver-adapter path (@prisma/adapter-better-sqlite3) flows through hooked better-sqlite3 with zero ORM false positives and blocks raw SQLi", async () => {
  protect();
  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), "zasp-prisma-adapter-"));
  const dbPath = path.join(workDir, "adapter.db");
  const prevUrl = process.env.PRISMA_TEST_DATABASE_URL;
  const dbUrl = `file:${dbPath.replace(/\\/g, "/")}`;
  process.env.PRISMA_TEST_DATABASE_URL = dbUrl;

  let prisma;
  let adapterConn;
  try {
    createTables(dbPath);
    const prismaMod = generateTestPrismaClient(workDir);
    hookPrismaModule(prismaMod);

    const adapter = new PrismaBetterSQLite3({ url: dbUrl });
    adapterConn = await adapter.connect();
    const adapterDb =
      adapterConn.client ??
      Object.values(adapterConn).find((v) => v && typeof v.prepare === "function");
    assert.equal(
      Boolean(
        adapterDb &&
          Object.getPrototypeOf(adapterDb)?.[
            Symbol.for("zasp.firewall.betterSqlite3.hooked.v1")
          ],
      ),
      true,
      "Driver adapter must route queries through the hooked better-sqlite3 prototype",
    );
    const { PrismaClient } = prismaMod;
    prisma = new PrismaClient({ adapter });
    await prisma.$connect();

    // Clear buffered events before testing single-event raw SQLi blocking
    getRuntime().drainEventBatch(100);

    // 1. Entire ordinary Prisma ORM suite via driver adapter -> ZERO blocks!
    await runOrdinaryOrmSuite(prisma, "adapter");

    // 2. Raw SQL injection via driver adapter -> BLOCKED once (no double block/event)!
    const attack = "' OR '1'='1";
    await assert.rejects(
      () =>
        runWithContext(
          {
            method: "GET",
            route: "/adapter/raw",
            inputs: [{ source: "query", path: "name", value: attack }],
          },
          () =>
            prisma.$queryRawUnsafe(
              `SELECT id, name FROM "Author" WHERE name = '${attack}'`,
            ),
        ),
      (err) => err instanceof FirewallBlockedError && err.ruleId === "sql_injection",
    );
    const batch = getRuntime().drainEventBatch(100);
    assert.equal(
      batch.events.length,
      1,
      `Expected exactly 1 SQLi event (no duplicate driver-adapter check), got ${batch.events.length}`,
    );

    // 3. Benign $queryRawUnsafe via driver adapter -> ALLOWED (zero double-block)!
    const benignRows = await runWithContext(
      {
        method: "GET",
        route: "/adapter/benign",
        inputs: [{ source: "query", path: "name", value: "O'Reilly" }],
      },
      () =>
        prisma.$queryRawUnsafe(
          `SELECT id, name FROM "Author" WHERE name = ?`,
          "O'Reilly",
        ),
    );
    assert.equal(benignRows.length, 1);
    assert.equal(benignRows[0].name, "O'Reilly");
  } finally {
    await prisma?.$disconnect().catch(() => {});
    await adapterConn?.close?.().catch?.(() => {});
    if (prevUrl === undefined) {
      delete process.env.PRISMA_TEST_DATABASE_URL;
    } else {
      process.env.PRISMA_TEST_DATABASE_URL = prevUrl;
    }
    try {
      fs.rmSync(workDir, { recursive: true, force: true, maxRetries: 3, retryDelay: 100 });
    } catch {
      // On Windows, Prisma's loaded query_engine DLL remains locked until process exit.
    }
  }
});
