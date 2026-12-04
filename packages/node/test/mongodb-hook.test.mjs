import assert from "node:assert/strict";
import test from "node:test";
import { MongoClient, ObjectId } from "mongodb";
import {
  FirewallBlockedError,
  getRuntime,
  protect,
  runWithContext,
  setFaultInjector,
} from "../dist/index.js";

test("mongodb Collection blocks NoSQL operator, $where, and pipeline injection before network", async () => {
  protect();
  const client = new MongoClient("mongodb://127.0.0.1:1", {
    serverSelectionTimeoutMS: 200,
    connectTimeoutMS: 200,
  });
  const coll = client.db("app").collection("users");
  const rt = getRuntime();
  rt.drainEventBatch(100);

  // 1. JSON body operator injection (`password: { $ne: "" }`) across async & sync Collection methods
  await runWithContext(
    {
      requestId: "req_mongo_atk_1",
      method: "POST",
      route: "/login",
      req: {
        method: "POST",
        url: "/login",
        body: { username: "admin", password: { $ne: "" } },
      },
    },
    async () => {
      await assert.rejects(
        () => coll.findOne({ username: "admin", password: { $ne: "" } }),
        (err) =>
          err instanceof FirewallBlockedError &&
          err.ruleId === "nosql_injection" &&
          err.requestId === "req_mongo_atk_1",
      );

      assert.throws(
        () => coll.find({ username: "admin", password: { $ne: "" } }),
        (err) =>
          err instanceof FirewallBlockedError &&
          err.ruleId === "nosql_injection",
      );

      await assert.rejects(
        () => coll.countDocuments({ password: { $ne: "" } }),
        (err) =>
          err instanceof FirewallBlockedError &&
          err.ruleId === "nosql_injection",
      );

      await assert.rejects(
        () => coll.deleteOne({ password: { $ne: "" } }),
        (err) =>
          err instanceof FirewallBlockedError &&
          err.ruleId === "nosql_injection",
      );
    },
  );

  // 2. Express qs-parsed query object (`?password[$gt]=`) & update/pipeline injection
  await runWithContext(
    {
      requestId: "req_mongo_atk_2",
      method: "POST",
      route: "/profile",
      req: {
        method: "POST",
        url: "/profile",
        query: { password: { $gt: "" } },
        body: {
          update: { $set: { role: "admin" } },
          stage: { $lookup: { from: "secrets", localField: "_id", foreignField: "uid", as: "s" } },
        },
      },
    },
    async () => {
      await assert.rejects(
        () => coll.updateOne({ _id: "u1" }, { $set: { role: "admin" } }),
        (err) =>
          err instanceof FirewallBlockedError &&
          err.ruleId === "nosql_injection",
      );

      await assert.rejects(
        () => coll.findOneAndUpdate({ _id: "u1" }, { $set: { role: "admin" } }),
        (err) =>
          err instanceof FirewallBlockedError &&
          err.ruleId === "nosql_injection",
      );

      assert.throws(
        () =>
          coll.aggregate([
            { $match: { active: true } },
            { $lookup: { from: "secrets", localField: "_id", foreignField: "uid", as: "s" } },
          ]),
        (err) =>
          err instanceof FirewallBlockedError &&
          err.ruleId === "nosql_injection",
      );
    },
  );

  // 3. $where JS injection
  await runWithContext(
    {
      requestId: "req_mongo_atk_3",
      method: "GET",
      route: "/search",
      inputs: [{ source: "query", path: "name", value: "' || '1'=='1" }],
    },
    async () => {
      await assert.rejects(
        () => coll.findOne({ $where: "this.name == '' || '1'=='1'" }),
        (err) =>
          err instanceof FirewallBlockedError &&
          err.ruleId === "nosql_injection",
      );
    },
  );

  const batch = rt.drainEventBatch(100);
  assert.ok(batch.events.length >= 1);
  assert.equal(batch.events[0].rule_id, "nosql_injection");
  assert.equal(batch.events[0].sink.kind, "nosql");
  assert.equal(batch.events[0].sink.package, "mongodb");
  assert.equal(batch.events[0].evidence, undefined);
});

test("mongodb Collection allows benign queries, BSON types, static operators, and fails open on fault", async () => {
  protect();
  const client = new MongoClient("mongodb://127.0.0.1:1");
  const coll = client.db("app").collection("orders");

  // Benign sync cursor creation (`find` & `aggregate` do not touch network until iterated)
  await runWithContext(
    {
      requestId: "req_mongo_ok",
      method: "POST",
      route: "/orders",
      req: {
        method: "POST",
        url: "/orders",
        body: { owner: "user_42", note: "$100 price in $HOME", category: "books" },
      },
    },
    async () => {
      const findCursor = coll.find({
        _id: new ObjectId(),
        status: { $in: ["open", "pending"] },
        owner: "user_42",
        note: "$100 price in $HOME",
        createdAt: { $gte: new Date("2026-01-01T00:00:00Z") },
        title: /^book/i,
      });
      assert.ok(findCursor);

      const aggCursor = coll.aggregate([
        { $match: { category: "books", deleted: { $ne: true } } },
        { $limit: 10 },
      ]);
      assert.ok(aggCursor);
    },
  );

  // Fault injection fails open without throwing FirewallBlockedError
  setFaultInjector(() => {
    throw new Error("mongodb detector fault");
  });
  try {
    await runWithContext(
      {
        requestId: "req_mongo_fault",
        method: "POST",
        route: "/login",
        req: {
          method: "POST",
          url: "/login",
          body: { password: { $ne: "" } },
        },
      },
      async () => {
        const cursor = coll.find({ password: { $ne: "" } });
        assert.ok(cursor);
      },
    );
  } finally {
    setFaultInjector(undefined);
    getRuntime().resetCircuitBreaker("mongodb");
  }
});
