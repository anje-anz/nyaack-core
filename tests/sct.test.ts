import { describe, expect, it } from "vitest"

import { readCtProof } from "../src/checks/ssl"
import { embeddedReceipts, parseLogList, provenReceipts } from "../src/sct"
import fixture from "./fixtures/nyaack-sct.json"

const certificate = Buffer.from(fixture.certificate, "base64")
const issuer = Buffer.from(fixture.issuer, "base64")
const logs = parseLogList(fixture.logList)

describe("certificate log proof", () => {
  it("verifies the receipts of a real certificate", async () => {
    const proof = await readCtProof(certificate, issuer, async () => logs)
    expect(proof.reason).toBe("ct_proof_verified")
    expect(proof.receipts).toBe(2)
    expect(new Set(proof.proofs.map((item) => item.operator)).size).toBe(2)
  })

  it("rejects a receipt when the signed bytes change", () => {
    const receipts = embeddedReceipts(certificate, issuer).map((receipt) => {
      const signed = Buffer.from(receipt.signed)
      signed[signed.length - 10] ^= 1
      return { ...receipt, signed }
    })
    expect(provenReceipts(receipts, logs)).toEqual([])
  })

  it("does not claim a proof it could not check", async () => {
    expect((await readCtProof(certificate, issuer, async () => { throw new Error("offline") })).reason).toBe("ct_proof_unverified")
    expect((await readCtProof(certificate, null)).reason).toBe("ct_proof_unverified")
    expect((await readCtProof(issuer, issuer, async () => logs)).reason).toBe("ct_proof_absent")
    expect((await readCtProof(Buffer.from([0x30, 0x84, 0xff]), issuer, async () => logs)).reason).toBe("ct_proof_unverified")
    expect((await readCtProof(null, null)).reason).toBe("ct_proof_unread")
  })
})
