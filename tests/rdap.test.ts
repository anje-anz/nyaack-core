import { describe, expect, it } from "vitest"

import { parseRdapBootstrap, rdapBasesForName, rdapDomainUrl } from "../src/rdap"

const BOOTSTRAP = parseRdapBootstrap({
  services: [
    [["com", "net"], ["https://rdap.verisign.com/com/v1/"]],
    [["uk", "co.uk"], ["https://rdap.nominet.uk/uk/"]],
    [["app"], ["https://pubapi.registry.google/rdap"]],
  ],
})

describe("rdap bootstrap", () => {
  it("picks the registry for the tld, and the longer suffix first", () => {
    expect(rdapBasesForName(BOOTSTRAP, "nyaack.app")).toEqual(["https://pubapi.registry.google/rdap"])
    expect(rdapBasesForName(BOOTSTRAP, "example.co.uk")).toEqual(["https://rdap.nominet.uk/uk/"])
    expect(rdapBasesForName(BOOTSTRAP, "example.com")).toEqual(["https://rdap.verisign.com/com/v1/"])
  })

  it("builds a domain url with or without a trailing slash", () => {
    expect(rdapDomainUrl("https://pubapi.registry.google/rdap", "nyaack.app")).toBe(
      "https://pubapi.registry.google/rdap/domain/nyaack.app"
    )
    expect(rdapDomainUrl("https://rdap.verisign.com/com/v1/", "example.com")).toBe(
      "https://rdap.verisign.com/com/v1/domain/example.com"
    )
  })
})
