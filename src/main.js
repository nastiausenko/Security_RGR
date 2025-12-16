const { RootCA } = require("./ca");
const { Network } = require("./network");
const { Node } = require("./node");
const { wait } = require("./crypto_utils");

async function main() {
  console.log("=== RGR TLS/SSL Handshake Simulation (Extended) ===");

  const root = new RootCA();

  const net = new Network({
  maxPacketBytes: 220,
  perHopDelayMs: 40,
  trace: true,
  showPackets: true,
  showChunkText: true
});

  const A = new Node("A", root);
  const B = new Node("B", root);
  const C = new Node("C", root);
  const D = new Node("D", root);
  const E = new Node("E", root);
  const F = new Node("F", root);

  for (const n of [A, B, C, D, E, F]) net.addNode(n);

  net.connect("A", "B");
  net.connect("B", "C");
  net.connect("C", "D");
  net.connect("D", "E");
  net.connect("B", "F");
  net.connect("F", "D");

  console.log("\nTopology neighbors:");
  for (const id of ["A", "B", "C", "D", "E", "F"]) {
    console.log(`  ${id}:`, net.neighbors(id).join(", "));
  }

  console.log("\n--- Handshake A <-> E ---");
  await A.tlsHandshake("E");

  console.log("\n--- Secure chat A -> E ---");
  await A.sendSecure("E", { type: "CHAT", text: "Hello! This message is sent via a secure channel." });

  console.log("\n--- Secure file A -> E ---");
  const bigText = "This is a test file.\n".repeat(80);
  await A.sendSecureFile("E", "test.txt", bigText);

  console.log("\n--- Handshake C <-> A ---");
  await C.tlsHandshake("A");
  
  console.log("\n--- Secure chat С -> A ---");
  await C.sendSecure("A", { type: "CHAT", text: "C is here. The channel is set up." });

  console.log("\n--- Broadcast from B ---");
  await net.broadcast("B", { kind: "ALERT", text: "Test broadcast via incomplete graph." }, { ttl: 6 });

  await wait(500);
  console.log("\n=== Done ===");
}

main().catch((e) => console.error("Fatal:", e));