# Blocking Websites with Cisco Umbrella and Analyzing Traffic with Wireshark

A practical networking and cybersecurity lab on applying a DNS-layer web policy with Cisco Umbrella, then capturing and examining the resulting network traffic with Wireshark.

| Project detail | Information |
|---|---|
| Author | Sujal Lamichhane |
| Program | BCS – Network Technology & Cyber Security |
| College | Forbes College, Bharatpur-2, Chitwan |
| Original project date | July 2024 |
| Project report | [`Ciscoumbrella-bysujal.docx`](Ciscoumbrella-bysujal.docx) |

> **Lab-use notice:** Run this exercise only on devices and networks you own or are authorized to administer. Use a test domain or obtain permission before changing a shared network’s web policy. Do not publish packet captures containing other users’ traffic, credentials, internal addresses, or personal data.

## Contents

- [Project overview](#project-overview)
- [How the traffic path works](#how-the-traffic-path-works)
- [Tools and prerequisites](#tools-and-prerequisites)
- [Configure a test block policy](#1-configure-a-test-block-policy)
- [Capture the test traffic](#2-capture-the-test-traffic)
- [Analyze the capture](#3-analyze-the-capture)
- [Record results](#record-results)
- [Troubleshooting](#troubleshooting)
- [Security, privacy, and limitations](#security-privacy-and-limitations)
- [Original report screenshots](#original-report-screenshots)
- [Glossary](#glossary)
- [Repository contents](#repository-contents)
- [References](#references)

## Project overview

### Purpose

This project demonstrates two connected tasks:

1. **Enforcement:** Configure Cisco Umbrella to block selected domain names for a defined network identity or managed endpoint.
2. **Observation:** Use Wireshark to capture a controlled access attempt and determine what DNS and follow-on traffic are visible at the capture point.

The experiment is useful for learning how DNS policy enforcement works and how to support a conclusion with packet-level evidence. It is **not** by itself a test of every kind of censorship or filtering. A DNS-layer block does not prove that IP blocking, deep packet inspection (DPI), or other mechanisms are being used.

### Questions the lab can answer

- Did the client issue a DNS query for the test domain during the capture?
- What response code and answer records did the resolver return?
- Did the browser make a follow-on request to a block-page host or another destination?
- Does an allowed control domain behave differently under the same capture conditions?
- What traffic is visible, and what remains hidden because of caching, encryption, or the capture location?

### Tools

| Tool | Role in the experiment |
|---|---|
| Cisco Umbrella dashboard | Configure the policy and the domain destination list. |
| Umbrella roaming client, where used | Applies the organization’s Umbrella policy to an enrolled endpoint away from the office network. Exact behavior depends on client status and configuration. |
| Wireshark | Capture packets and inspect DNS, HTTP, TLS, and other visible protocol metadata. |
| Test endpoint and browser | Generate repeatable DNS lookups and access attempts. |

## How the traffic path works

A simplified view of the experiment is below. The exact resolver path depends on whether the device is using a roaming client, network-level Umbrella DNS, another forwarding setup, or encrypted DNS. The diagram is conceptual; it is not a claim that every deployment uses the same packet sequence.

```mermaid
flowchart LR
    B[Browser or test command] --> O[Operating system DNS resolver]
    O --> R[Roaming client or configured DNS path]
    R --> U[Umbrella DNS service and policy]
    U -->|Allowed: normal DNS answer| D[Requested website]
    U -->|Blocked: policy response| O
    O -->|If configured and supported: block-page lookup/request| P[Umbrella block page]
    B -. traffic visible at selected interface .-> W[Wireshark capture]
    O -. DNS and follow-on traffic may be visible .-> W
```

### What to expect conceptually

When an application needs an address, it asks the operating system resolver for a DNS record, commonly an `A` record for IPv4 and/or an `AAAA` record for IPv6. Umbrella evaluates the request against the policy that applies to that user, device, network, and domain.

For an allowed domain, the resolver ordinarily returns the domain’s DNS answer. For a blocked domain, the policy response may be an error, a policy-specific answer, or a response that supports a block-page experience. The precise result depends on the Umbrella policy, client, product configuration, and browser. A browser block page may involve additional DNS and web requests; it is not safe to infer a universal HTTP status, destination address, or redirect sequence without examining the capture.

Wireshark only shows packets that cross the selected interface and are not hidden by the capture point or encryption. A local roaming client may change what DNS traffic appears on the physical interface. DNS-over-HTTPS (DoH), DNS-over-TLS (DoT), VPNs, caches, and browser features can also change what is observable.

## Tools and prerequisites

Before starting, prepare:

- An Umbrella account with permission to edit the relevant policy and destination list.
- A test endpoint enrolled in the intended network identity or roaming-client identity.
- Wireshark installed on that endpoint, or a capture point that can observe its traffic.
- A domain you are authorized to use for testing. The original report used `kali.org` and `forbescollege.edu.np`; treat these as historical examples, not as a guarantee that they are currently blocked or suitable for testing.
- An allowed control domain for comparison.
- A place to save the capture (`.pcapng`) and record the test date, device, network, and policy conditions.

Umbrella dashboard labels and workflows can change over time. Follow the equivalent current controls in your tenant rather than assuming that every account uses the same menu names.

## 1. Configure a test block policy

1. **Confirm the test scope.** Identify the endpoint and the policy identity that should receive the test rule. Avoid changing a production-wide policy for a classroom demonstration.
2. **Register the network if needed.** In the Umbrella dashboard, add the public network address when using network-based identity. A changing public IP may require an updated network identity. This step is not a substitute for endpoint enrollment when using a roaming-client identity.
3. **Install or verify the roaming client if used.** Install the supported client using your organization’s deployment instructions. Confirm that it is active and associated with the intended Umbrella organization and identity. Do not assume that installation alone proves policy is applying.
4. **Create or select a destination list.** In the dashboard, open the policy and destination-list controls (the original report refers to **Policies → Destination Lists → Global Block**). Add the authorized test domain, then save the list.
5. **Attach the list to the applicable policy.** Verify the policy is enabled, applies to the test identity, and includes the block action for the destination list. Saving a list that is not used by the active policy may have no effect.
6. **Allow for policy and cache effects.** Follow the tenant’s policy deployment behavior. Existing DNS answers may be cached on the endpoint, browser, roaming client, or resolver.
7. **Check the baseline.** Before the block takes effect, or with a separate allowed test domain, confirm that the endpoint has working DNS and network connectivity. Record the baseline so later failures are not misattributed to the policy.

> **Screenshot placeholder — Umbrella policy:** Add a sanitized screenshot showing the relevant destination list and policy association. Remove account names, email addresses, public IPs, and other sensitive details before sharing it.

## 2. Capture the test traffic

### Prepare a repeatable test

Record the following before capturing:

- Test date and time, including time zone.
- Operating system, network, and active interface.
- Whether the roaming client is active and which identity is expected to apply.
- Test domain, allowed control domain, and browser or command used.
- Any DNS cache-clearing or browser restart performed.

To reduce stale-cache effects, clear the operating-system DNS cache when appropriate and permitted, then make one fresh lookup. On Windows, for example, an administrator or user with the needed permissions can run:

```text
ipconfig /flushdns
```

This clears the Windows DNS client cache, but does not necessarily clear browser, roaming-client, or upstream resolver caches. On other operating systems, use the platform’s documented DNS-cache procedure.

### Wireshark steps

1. Open Wireshark and select the interface carrying the endpoint’s network traffic. Interface names and counters can help identify the active adapter; a short test capture can confirm the choice.
2. Start with **no capture filter** for the first run if practical. A narrow capture filter can discard useful traffic before you know which resolver path is in use.
3. Start capturing before making the test request.
4. Trigger exactly one lookup for the blocked test domain, then try opening it in the browser if the exercise includes block-page behavior.
5. Test the allowed control domain under the same conditions, preferably in a separate capture or clearly separated time window.
6. Stop the capture and save it as a `.pcapng` file. Use a descriptive name, for example `umbrella-block-test-YYYY-MM-DD.pcapng`.
7. Keep the original capture unchanged. Create a redacted copy before sharing any evidence.

> **Screenshot placeholder — Wireshark interface:** Add a screenshot showing the selected interface and packet capture starting. Hide unrelated interface names or identifying information if necessary.

> **Screenshot placeholder — test attempt:** Add a screenshot of the controlled blocked-domain attempt and a matching timestamp. Do not include unrelated browser tabs or personal information.

### Capture filters versus display filters

A **capture filter** (BPF syntax) limits which packets are saved. For example, `port 53` captures ordinary DNS over UDP or TCP, but can miss relevant traffic when DNS is encrypted, tunneled, or handled locally. Use it only when you know that this is the traffic path you need.

A **display filter** hides packets from the current view without deleting them from the saved capture. It is generally safer during initial analysis because you can broaden the view again.

## 3. Analyze the capture

Start broad, then narrow the view. These Wireshark display filters are useful starting points:

| Purpose | Display filter |
|---|---|
| DNS packets | `dns` |
| Queries for a particular domain | `dns.qry.name == "example.com"` |
| DNS responses | `dns.flags.response == 1` |
| DNS responses with a non-zero response code | `dns.flags.response == 1 && dns.flags.rcode != 0` |
| Ordinary DNS over UDP or TCP | `udp.port == 53 \|\| tcp.port == 53` |
| HTTP responses with status 302, if HTTP is visible and dissected | `http.response.code == 302` |
| TLS ClientHello messages | `tls.handshake.type == 1` |
| TLS SNI containing a block-page hostname, if SNI is present | `tls.handshake.extensions_server_name contains "block.opendns.com"` |

Replace `example.com` with the exact test domain. Filters are investigative aids, not proof that a policy was or was not applied. For example, an empty `dns` view may mean that the query was cached, encrypted, tunneled, or captured on the wrong interface.

### DNS analysis checklist

For each query/response pair, inspect:

1. **Query name and type:** Is the requested name the test domain? Is the client asking for `A`, `AAAA`, or another record type?
2. **Response code:** Check `NOERROR`, `NXDOMAIN`, or another response code. `NOERROR` alone does not mean the expected website address was returned; inspect the answer section too.
3. **Answer records:** Record any `A`, `AAAA`, or `CNAME` records and their TTLs. Compare them with the allowed control and with the expected policy behavior for this tenant.
4. **Query/response pairing:** Match transaction ID, endpoints, and timestamps. Retries and parallel `A`/`AAAA` lookups are common.
5. **Resolver path:** Note the packet’s source and destination addresses, transport, and interface. These details can help identify whether the capture shows a local stub, network resolver, or another path, but should be interpreted in context.
6. **Follow-on traffic:** If the browser displays a block page, inspect whether it resolves and contacts another hostname. If the traffic is HTTPS, the page content is encrypted unless decryption is specifically configured; do not expect Wireshark to show the full URL or page content by default.

### Interpreting a possible block-page flow

A DNS policy decision and a web redirect are different events. DNS returns records or an error; an HTTP redirect is a web response. Depending on the configured block-page behavior, a client may receive a policy-specific DNS answer and then request a block-page host, or it may simply receive a DNS error or browser error. HTTPS can produce additional certificate or browser behavior. Therefore:

- Do not assume every block produces HTTP `302`.
- Do not assume the block-page hostname or IP address is identical in every deployment.
- Confirm any redirect by finding the actual HTTP response in the capture; the `http` filter will not expose encrypted HTTPS content.
- Use the Umbrella policy/logging view as a second source of evidence when available.

> **Screenshot placeholder — DNS evidence:** Add a Wireshark screenshot showing the test query and its response fields (query name, response code, answer section, and timestamps). Redact client/public IPs before publication.

> **Screenshot placeholder — follow-on traffic:** If a block page is observed, add a separate screenshot showing the relevant DNS or web request/response sequence. Label fields that are directly visible; do not infer encrypted contents.

## Record results

The original project report describes a DNS-level block and a block-page experience. The repository currently contains the report but no standalone packet capture, so exact DNS response codes, answer addresses, HTTP status codes, and timings cannot be independently confirmed from the repository alone. Fill in this table from your own authorized capture rather than copying assumed values.

| Test | Query observed? | DNS response code | Answer / CNAME | Follow-on request or page | Evidence (frame numbers) |
|---|---|---|---|---|---|
| Blocked test domain | To be measured | To be measured | To be measured | To be measured | To be recorded |
| Allowed control domain | To be measured | To be measured | To be measured | To be measured | To be recorded |

A strong result includes the policy configuration, the client identity, a fresh DNS query, its matching response, and a comparison with a control test. Keep observations separate from interpretation; for example, report the response code and answer first, then explain why they are consistent with the configured policy.

## Troubleshooting

| Symptom | Possible causes | Checks |
|---|---|---|
| No DNS packets appear | Wrong interface; cached lookup; encrypted DNS; roaming-client tunnel; capture started too late | Confirm interface counters, start before the lookup, retry after an appropriate cache clear, and inspect the client/resolver configuration. |
| The domain still resolves normally | Policy not attached or not enabled; wrong identity; propagation delay; cached answer; domain mismatch | Verify the test endpoint’s effective identity and policy, exact domain entry, policy status, and a fresh lookup. Check Umbrella activity logs if available. |
| DNS response is visible but browser does not show a block page | Policy may return an error rather than a redirect; browser cache or HTTPS behavior; block-page settings; network access issue | Examine the actual response and policy configuration. Do not treat a missing page as proof that the DNS policy failed. |
| Browser shows a block page but Wireshark shows no HTTP 302 | Page may use HTTPS, a different flow, or a policy response other than HTTP redirection | Inspect DNS and TLS metadata and verify the policy event in Umbrella. Encrypted page content is not ordinarily visible in a packet capture. |
| Only some clients are blocked | Different network/device identities, roaming-client status, IPv4/IPv6 path differences, or different DNS configuration | Compare identity and resolver configuration on working and non-working clients; test `A` and `AAAA` behavior. |
| Repeated queries or inconsistent results | Retries, parallel record types, caches, roaming between networks, or multiple resolvers | Note timestamps, record types, interfaces, client state, and policy identity for each run. |

## Security, privacy, and limitations

- Capture only traffic needed for the lab and only with authorization. A packet capture can contain names, IP addresses, session metadata, and sometimes sensitive application data.
- DNS-layer filtering controls name resolution; it is not equivalent to blocking every possible connection to an IP address. Other controls may be needed for a broader security policy.
- DNS encryption, VPNs, proxies, browser caches, IPv6, and application-specific resolvers can affect policy visibility or the packets seen at a particular interface. Their presence should be documented as a limitation, not silently treated as evidence of a policy failure.
- This project’s capture method can demonstrate the behavior observed in one environment. It cannot, without additional experiments, establish that Umbrella uses DPI or IP blocking in that environment.
- Keep packet captures private. Before publishing screenshots or `.pcapng` files, inspect and redact identifying information and unrelated traffic.
- Use filtering to enforce an authorized organizational or classroom policy. This README does not provide instructions for evading an organization’s security controls.

## Original report screenshots

These 14 PNGs are extracted from the original report in document order. Click a preview to open its full-size image. They are unredacted copies of the report images and may show device, network, or account details.

<details>
<summary>View the 14 extracted images</summary>

### 1. Forbes College logo
[![Forbes College logo](docs/screenshots/01-forbes-college-logo.png)](docs/screenshots/01-forbes-college-logo.png)

### 2. Cisco Umbrella sign-in page
[![Cisco Umbrella sign-in page](docs/screenshots/02-umbrella-login.png)](docs/screenshots/02-umbrella-login.png)

### 3. Network identity configuration
[![Network identity configuration](docs/screenshots/03-network-identity.png)](docs/screenshots/03-network-identity.png)

### 4. Roaming-client status
[![Roaming-client status](docs/screenshots/04-roaming-client-status.png)](docs/screenshots/04-roaming-client-status.png)

### 5. Global Block destination list
[![Global Block destination list](docs/screenshots/05-global-block-list.png)](docs/screenshots/05-global-block-list.png)

### 6. Wireshark capture screen
[![Wireshark capture screen](docs/screenshots/06-wireshark-capture-screen.png)](docs/screenshots/06-wireshark-capture-screen.png)

### 7. Wireshark interface selection
[![Wireshark interface selection](docs/screenshots/07-wireshark-interface-selection.png)](docs/screenshots/07-wireshark-interface-selection.png)

### 8. Wireshark capture control
[![Wireshark capture control](docs/screenshots/08-wireshark-capture-control.png)](docs/screenshots/08-wireshark-capture-control.png)

### 9. Block page for kali.org
[![Umbrella block page for kali.org](docs/screenshots/09-blocked-kali-org.png)](docs/screenshots/09-blocked-kali-org.png)

### 10. Block page for Forbes College
[![Umbrella block page for Forbes College](docs/screenshots/10-blocked-forbes-college.png)](docs/screenshots/10-blocked-forbes-college.png)

### 11. Stop-capture control
[![Wireshark stop-capture control](docs/screenshots/11-stop-capture.png)](docs/screenshots/11-stop-capture.png)

### 12. Wireshark display filter
[![Wireshark display filter](docs/screenshots/12-wireshark-display-filter.png)](docs/screenshots/12-wireshark-display-filter.png)

### 13. Wireshark traffic analysis
[![Wireshark traffic analysis](docs/screenshots/13-wireshark-traffic-analysis.png)](docs/screenshots/13-wireshark-traffic-analysis.png)

### 14. DNS response analysis
[![Wireshark DNS response analysis](docs/screenshots/14-dns-response-analysis.png)](docs/screenshots/14-dns-response-analysis.png)

</details>

## Glossary

| Term | Meaning |
|---|---|
| DNS | Domain Name System; translates names such as `example.com` into records including IP addresses. |
| DNS resolver | The service that processes DNS queries and returns answers or errors. |
| Destination list | A set of domains used by an Umbrella policy to apply an allow or block action. |
| Roaming client | Endpoint software used to apply Umbrella policy when a device is away from a protected network, subject to its configuration and status. |
| Capture filter | A filter applied while capturing that determines which packets are saved. |
| Display filter | A Wireshark expression that changes which saved packets are currently shown. |
| `A` / `AAAA` | DNS record types for IPv4 / IPv6 addresses. |
| CNAME | DNS alias record that points one domain name to another. |
| DoH / DoT | DNS over HTTPS / DNS over TLS; encrypted DNS transports that can make DNS queries appear as encrypted web or TLS traffic in a capture. |
| SNI | TLS Server Name Indication; a hostname sometimes visible in a TLS handshake, depending on protocol and configuration. |
| TTL | Time to live; a DNS value that indicates how long a record may be cached. |
| PCAPNG | A common packet-capture file format supported by Wireshark. |

## Repository contents

| File | Description |
|---|---|
| `README.md` | Project overview, lab procedure, analysis guide, and reporting notes. |
| `Ciscoumbrella-bysujal.docx` | Original project report with setup and capture screenshots. |
| `docs/screenshots/` | The 14 PNG images extracted from the report. |

## References

- [Cisco Umbrella](https://umbrella.cisco.com/)
- [Cisco Umbrella documentation](https://docs.umbrella.com/)
- [Wireshark downloads](https://www.wireshark.org/download.html)
- [Wireshark User’s Guide](https://www.wireshark.org/docs/wsug_html_chunked/)
- [Wireshark display-filter reference](https://www.wireshark.org/docs/dfref/)
- [Kali Linux](https://www.kali.org/) and [Forbes College](https://forbescollege.edu.np/) — domains cited in the original report as examples; their current policy status is not asserted here.

---

*This README expands the July 2024 project report into a reproducible lab and analysis guide. Product interfaces and network behavior can change; verify all observations in the environment being tested.*
