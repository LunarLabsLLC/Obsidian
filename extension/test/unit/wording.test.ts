import { describe, expect, test } from "bun:test";
import {
  addressLabel,
  asText,
  clock,
  copyNote,
  droppedNote,
  HELD_MARKS,
  headingLabel,
  heldSpoken,
  ipAddressLine,
  offNote,
  portDecides,
  reach,
  savedNotice,
  schemeAlone,
  spokenTime,
  tabLabel,
  unfilledNote,
  waitingSpoken,
} from "../../src/popup/wording.ts";
import { fillsOn, parseSiteUrl } from "../../src/shared/site/site.ts";

const addressOf = (url: string) => {
  const site = parseSiteUrl(url);
  if (!site) throw new Error(url);
  return { host: site.host, port: site.port || null };
};

describe("address label", () => {
  test("a port that is not the default is written with the host", () => {
    expect(addressLabel(addressOf("http://bank.example:8443/login"))).toBe("bank.example:8443");
    expect(addressLabel(addressOf("http://192.168.1.10:8080"))).toBe("192.168.1.10:8080");
    expect(addressLabel(addressOf("http://[::1]:8080"))).toBe("[::1]:8080");
  });

  test("a default port is never written", () => {
    expect(addressLabel(addressOf("http://bank.example:80/"))).toBe("bank.example");
    expect(addressLabel(addressOf("https://bank.example:443/"))).toBe("bank.example");
    expect(addressLabel(addressOf("https://192.168.1.10"))).toBe("192.168.1.10");
  });

  test("the label follows the match: same label when the fill rule agrees, another label when it does not", () => {
    for (const [item, page] of [
      ["http://bank.example:80", "http://bank.example"],
      ["https://bank.example:443", "https://bank.example"],
      ["http://bank.example:8443", "http://bank.example:8443"],
      ["http://10.0.0.1:8080", "http://10.0.0.1:8080"],
    ] as const) {
      expect(fillsOn(item, true, page)).toBe(addressLabel(addressOf(item)) === addressLabel(addressOf(page)));
    }
    expect(fillsOn("http://bank.example:8443", true, "http://bank.example:9000")).toBe(false);
    expect(addressLabel(addressOf("http://bank.example:8443"))).not.toBe(addressLabel(addressOf("http://bank.example:9000")));
  });
});

describe("when the port decides", () => {
  test("exact address and IP addresses only", () => {
    expect(portDecides({ host: "bank.example", exact: true })).toBe(true);
    expect(portDecides({ host: "bank.example", exact: false })).toBe(false);
    expect(portDecides({ host: "192.168.1.10", exact: false })).toBe(true);
    expect(portDecides({ host: "[::1]", exact: false })).toBe(true);
  });

  test("a non-exact login for a name fills across ports", () => {
    expect(fillsOn("http://bank.example:8443", false, "http://bank.example:9000")).toBe(true);
    expect(fillsOn("http://bank.example:8443", true, "http://bank.example:9000")).toBe(false);
    expect(fillsOn("http://192.168.1.10:8080", false, "http://192.168.1.10:9090")).toBe(false);
  });
});

describe("the line under the switch and the New login hint", () => {
  test("exact address names the port", () => {
    expect(asText(reach({ host: "bank.example", port: "8443" }, true))).toBe("Fills on bank.example:8443 only.");
    expect(asText(reach({ host: "bank.example", port: null }, true))).toBe("Fills on bank.example only.");
  });

  test("without the exact switch nothing changes and the port is not written", () => {
    expect(asText(reach({ host: "bank.example", port: "8443" }, false))).toBe("Fills on any address at bank.example.");
    expect(asText(reach({ host: "login.bank.example", port: "8443" }, false))).toBe(
      "Fills on login.bank.example and any other address at bank.example.",
    );
  });

  test("an IP address names its port even without the switch", () => {
    expect(asText(reach({ host: "192.168.1.10", port: "8080" }, false))).toBe("Fills on 192.168.1.10:8080 only.");
    expect(asText(ipAddressLine({ host: "192.168.1.10", port: "8080" }))).toBe(
      "Fills on 192.168.1.10:8080 only. A login for an IP address never fills on another address or port.",
    );
  });
});

describe("the note when fill is off", () => {
  test("exact address names both ports", () => {
    const item = { host: "bank.example", port: "8443", exact: true, url: "http://bank.example:8443" };
    expect(asText(offNote(item, { host: "bank.example", port: "9000", scheme: "http:" }))).toBe(
      "Set to fill on bank.example:8443 only. This tab is bank.example:9000, so fill is off here; copying still works.",
    );
    expect(fillsOn("http://bank.example:8443", true, "http://bank.example:9000")).toBe(false);
  });

  test("exact address on a default port on the tab is written without it", () => {
    const item = { host: "bank.example", port: "8443", exact: true, url: "http://bank.example:8443" };
    expect(asText(offNote(item, { host: "bank.example", port: null, scheme: "http:" }))).toBe(
      "Set to fill on bank.example:8443 only. This tab is bank.example, so fill is off here; copying still works.",
    );
  });

  test("IP address says where it was saved", () => {
    const item = { host: "192.168.1.10", port: "8080", exact: false, url: "http://192.168.1.10:8080" };
    expect(asText(offNote(item, { host: "192.168.1.10", port: "9090", scheme: "http:" }))).toBe(
      "Saved for 192.168.1.10:8080. This tab is 192.168.1.10:9090, so fill is off here; copying still works.",
    );
    expect(fillsOn("http://192.168.1.10:8080", false, "http://192.168.1.10:9090")).toBe(false);
  });

  test("a login for a name that fills across ports keeps its old wording with no port", () => {
    const item = { host: "bank.example", port: "8443", exact: false, url: "http://bank.example:8443" };
    expect(asText(offNote(item, { host: "bank.example", port: "9000", scheme: "http:" }))).toBe(
      "Set to fill on bank.example only. This tab is bank.example, so fill is off here; copying still works.",
    );
  });

  test("a secure login on a tab that is not secure names the scheme, whatever the switch says", () => {
    const sentence = "Saved for a secure address (https). This tab is not secure (http), so fill is off here; copying still works.";
    for (const [url, exact, tab] of [
      ["https://bank.example", false, { host: "bank.example", port: null }],
      ["https://bank.example", true, { host: "bank.example", port: null }],
      ["https://bank.example:8443", true, { host: "bank.example", port: "8443" }],
      ["https://bank.example", false, { host: "login.bank.example", port: "8080" }],
      ["https://192.168.1.10:8443", false, { host: "192.168.1.10", port: "8443" }],
    ] as const) {
      const site = addressOf(url);
      const page = `${tab.host}${tab.port ? `:${tab.port}` : ""}`;
      expect(fillsOn(url, exact, `http://${page}`)).toBe(false);
      expect(fillsOn(url, exact, `https://${page}`)).toBe(true);
      expect(asText(offNote({ ...site, exact, url }, { ...tab, scheme: "http:" }))).toBe(sentence);
    }
  });

  test("the scheme is named only when it alone keeps the login off", () => {
    const tab = { host: "bank.example", port: "9000", scheme: "http:" };
    expect(schemeAlone({ url: "https://bank.example:8443", exact: true }, tab)).toBe(false);
    expect(schemeAlone({ url: "https://other.example", exact: false }, tab)).toBe(false);
    expect(schemeAlone({ url: "http://bank.example:8443", exact: true }, tab)).toBe(false);
    expect(schemeAlone({ url: "http://bank.example", exact: true }, { host: "bank.example", port: "443", scheme: "http:" })).toBe(false);
    expect(schemeAlone({ url: "https://bank.example", exact: false }, { ...tab, scheme: "https:" })).toBe(false);
    expect(schemeAlone({ url: null, exact: false }, tab)).toBe(false);
    expect(asText(offNote({ host: "bank.example", port: "8443", exact: true, url: "https://bank.example:8443" }, tab))).toBe(
      "Set to fill on bank.example:8443 only. This tab is bank.example:9000, so fill is off here; copying still works.",
    );
  });
});

describe("the Fill button and the suggested row", () => {
  test("name the tab's port when the port decides the fill", () => {
    expect(tabLabel({ host: "127.0.0.1", port: "37683" }, false)).toBe("127.0.0.1:37683");
    expect(tabLabel({ host: "bank.example", port: "8443" }, true)).toBe("bank.example:8443");
    expect(tabLabel({ host: "bank.example", port: "8443" }, false)).toBe("bank.example");
    expect(tabLabel({ host: "bank.example", port: null }, true)).toBe("bank.example");
  });
});

describe("list wording", () => {
  test("headings name the port on an IP address tab only", () => {
    expect(headingLabel({ host: "127.0.0.1", port: "9090" })).toBe("127.0.0.1:9090");
    expect(headingLabel({ host: "127.0.0.1", port: null })).toBe("127.0.0.1");
    expect(headingLabel({ host: "bank.example", port: "9090" })).toBe("bank.example");
  });
});

describe("the note after copying from a login for somewhere else", () => {
  const base = { url: "http://bank.example:8443", host: "bank.example", port: "8443", fills: false };
  const tab = (host: string, port: string | null = null, scheme = "http:") => ({ host, port, scheme });
  const note = (...args: Parameters<typeof copyNote>) => {
    const parts = copyNote(...args);
    return parts && asText(parts);
  };

  test("names the address when the port decides, the site otherwise", () => {
    expect(note({ ...base, exact: true }, tab("bank.example", "9000"))).toBe(
      "This login is for bank.example:8443, not this address. Check where you paste it.",
    );
    expect(note({ ...base, url: "http://192.168.1.10:8080", host: "192.168.1.10", port: "8080", exact: false }, tab("192.168.1.11"))).toBe(
      "This login is for 192.168.1.10:8080, not this address. Check where you paste it.",
    );
    expect(note({ ...base, exact: false }, tab("other.example"))).toBe(
      "This login is for bank.example, not this site. Check where you paste it.",
    );
  });

  test("names the scheme when the scheme alone keeps the login off", () => {
    expect(note({ ...base, url: "https://bank.example", port: null, exact: false }, tab("bank.example"))).toBe(
      "This login is for a secure address (https). This tab is not secure (http). Check where you paste it.",
    );
  });

  test("the address is the part drawn as an address", () => {
    expect(copyNote({ ...base, exact: true }, tab("bank.example", "9000"))).toContainEqual({ ident: "bank.example:8443" });
  });

  test("nothing for a login that fills here, a tab with no site or a login with no website", () => {
    expect(copyNote({ ...base, exact: true, fills: true }, tab("bank.example", "8443"))).toBeNull();
    expect(copyNote({ ...base, exact: true }, { host: "", port: null, scheme: null })).toBeNull();
    expect(copyNote({ ...base, url: null, host: null, exact: true }, tab("bank.example"))).toBeNull();
  });
});

describe("unfilled note", () => {
  const SAID = "Obsidian could not fill on this page. The sign-in form may be in a part of the page that Obsidian does not fill.";

  test("names only what the login holds to copy", () => {
    expect(unfilledNote({ username: "sam@bank.example", hasPassword: true })).toBe(
      `${SAID} Copy the username and the password from the login instead.`,
    );
    expect(unfilledNote({ username: null, hasPassword: true })).toBe(`${SAID} Copy the password from the login instead.`);
    expect(unfilledNote({ username: "sam@bank.example", hasPassword: false })).toBe(`${SAID} Copy the username from the login instead.`);
    expect(unfilledNote({ username: null, hasPassword: false })).toBe(SAID);
  });
});

describe("saved notice", () => {
  test("a login with a website names the address", () => {
    expect(asText(savedNotice({ host: "popup.example", port: null, address: true, vault: "Personal" }))).toBe(
      "Saved the login for popup.example to Personal. ",
    );
  });

  test("a login for a name host leaves the port out even when the tab had one", () => {
    expect(asText(savedNotice({ host: "popup.example", port: "8443", address: true, vault: "Personal" }))).toBe(
      "Saved the login for popup.example to Personal. ",
    );
  });

  test("a login for an IP address names the port it fills on", () => {
    expect(asText(savedNotice({ host: "127.0.0.1", port: "37683", address: true, vault: "Personal" }))).toBe(
      "Saved the login for 127.0.0.1:37683 to Personal. ",
    );
    expect(asText(savedNotice({ host: "127.0.0.1", port: null, address: true, vault: "Personal" }))).toBe(
      "Saved the login for 127.0.0.1 to Personal. ",
    );
  });

  test("a login without a website names the login, and the name is not an address", () => {
    const parts = savedNotice({ host: "No Site Login", port: null, address: false, vault: "Personal" });
    expect(asText(parts)).toBe("Saved No Site Login to Personal. ");
    expect(parts).toContainEqual({ name: "No Site Login" });
    expect(parts.some((part) => typeof part === "object" && "ident" in part)).toBe(false);
  });
});

describe("waiting login countdown (#377)", () => {
  test("the visible time is minutes and two-digit seconds", () => {
    expect(clock(295)).toBe("4:55");
    expect(clock(60)).toBe("1:00");
    expect(clock(5)).toBe("0:05");
    expect(clock(0)).toBe("0:00");
  });

  test("the spoken time names its units and leaves out a zero part", () => {
    expect(spokenTime(295)).toBe("4 minutes 55 seconds");
    expect(spokenTime(240)).toBe("4 minutes");
    expect(spokenTime(61)).toBe("1 minute 1 second");
    expect(spokenTime(60)).toBe("1 minute");
    expect(spokenTime(30)).toBe("30 seconds");
    expect(spokenTime(1)).toBe("1 second");
    expect(spokenTime(0)).toBe("0 seconds");
  });

  test("the sentence said when the popup opens carries the time it had then", () => {
    expect(waitingSpoken("new.example", 295)).toBe(
      "A login for new.example is waiting. Nothing is saved until you confirm it on the page. It is held in memory for 4 minutes 55 seconds more and dropped if you close this popup.",
    );
  });

  test("of the 299 seconds that follow, only the six marks are said", () => {
    const said = Array.from({ length: 299 }, (_, index) => 299 - index).filter((left) => heldSpoken("new.example", left) !== null);
    expect(said).toEqual(HELD_MARKS);
    expect(said).toEqual([240, 180, 120, 60, 30, 10]);
    expect(heldSpoken("new.example", 240)).toBe("The login for new.example is held for 4 minutes more.");
    expect(heldSpoken("new.example", 60)).toBe("The login for new.example is held for 1 minute more.");
    expect(heldSpoken("new.example", 10)).toBe("The login for new.example is held for 10 seconds more.");
  });

  test("the end says the login was dropped, in the words the banner then shows", () => {
    expect(heldSpoken("new.example", 0)).toBe(
      "The login for new.example was dropped. Nothing was saved. To save it, sign in on the page again.",
    );
    expect(heldSpoken("new.example", 0)).toBe(asText(droppedNote("new.example")));
    expect(droppedNote("new.example")).toContainEqual({ ident: "new.example" });
  });
});
