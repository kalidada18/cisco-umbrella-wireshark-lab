# Blocking Websites with Cisco Umbrella and Analyzing Traffic with Wireshark

A hands-on networking lab: apply a DNS-layer web policy with Cisco Umbrella, then use Wireshark to see exactly what happens on the wire when a blocked domain is requested.

| Project detail | Information |
|---|---|
| Author | Sujal Lamichhane |
| Program | BCS – Network Technology & Cyber Security |
| College | Forbes College, Bharatpur-2, Chitwan |
| Original project date | July 2024 |
| Project report | [`Ciscoumbrella-bysujal.docx`](Ciscoumbrella-bysujal.docx) |

> **Lab-use notice:** Run this exercise only on devices and networks you own or are authorized to administer. Use a test domain or obtain permission before changing a shared network's web policy. Do not publish packet captures containing other users' traffic, credentials, internal addresses, or personal data.

## Workflow at a glance

1. **Block** — Add test domains to an Umbrella destination list and attach the list to your policy.
2. **Capture** — Start Wireshark on the client's interface, flush DNS caches, and trigger one request per test domain.
3. **Analyze** — Filter for `dns` traffic and check query names, response codes, answer records, and follow-on block-page requests.
4. **Document** — Record results in the worksheet below, with screenshot and packet evidence.

Each step is detailed in the numbered sections that follow. The full procedure takes roughly 30 minutes on an enrolled test device.

## Contents

- [Workflow at a glance](#workflow-at-a-glance)
- [Project overview](#project-overview)
- [How the traffic path works](#how-the-traffic-path-works)
- [Tools and prerequisites](#tools-and-prerequisites)
- [Step 1: Configure a test block policy](#step-1-configure-a-test-block-policy)
- [Step 2: Capture the test traffic](#step-2-capture-the-test-traffic)
- [Step 3: Analyze the capture](#step-3-analyze-the-capture)
- [Results](#results)
- [Troubleshooting](#troubleshooting)
- [Security, privacy, and limitations](#security-privacy-and-limitations)
- [Original report screenshots](#original-report-screenshots)
- [Glossary](#glossary)
- [Repository contents](#repository-contents)
- [References](#references)

## Project overview

This lab pairs two tasks: **enforcement** (make Umbrella block specific domains) and **observation** (watch the resulting traffic in Wireshark). Working both sides teaches how DNS policy enforcement behaves from the client's perspective, and it trains you to back conclusions with packet-level evidence instead of assumptions.

### Questions this lab answers

- Did the client issue a DNS query for the test domain during the capture?
- What response code and answer records did the resolver return?
- Did the browser make follow-on requests to a block-page host?
- Does an allowed control domain behave differently under identical conditions?
- Which traffic is visible at the capture point, and what stays hidden because of caching, encryption, or interface placement?

### What this lab does not prove

A DNS-layer block shows only that name resolution was filtered. It says nothing on its own about IP blocking, deep packet inspection (DPI), or other filtering mechanisms. Keep claims scoped to what the capture actually shows.

## How the traffic path works

The exact resolver path depends on your setup: a roaming client, network-level Umbrella DNS, another forwarder, or encrypted DNS all produce different packet sequences. The diagram below is conceptual, not a claim about every deployment.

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

In normal operation, an application asks the OS resolver for an `A` (IPv4) or `AAAA` (IPv6) record. Umbrella evaluates the request against the policy bound to that user, device, network, and domain, then returns either the answer or a policy response.

Three things change what Wireshark can show you:

- **Placement.** A roaming client on the endpoint moves DNS handling away from the physical interface; capture where the traffic actually flows, not where you assume it does.
- **Encryption.** DNS-over-HTTPS (DoH), DNS-over-TLS (DoT), and VPNs hide query contents as ordinary web or TLS traffic. HTTPS block pages expose hostnames via SNI at best, never page content, without configured decryption.
- **Caching.** Endpoint, browser, roaming-client, and upstream resolver caches all serve stale answers. Flush the client cache before each test run.

## Tools and prerequisites

- An Umbrella account with permission to edit policies and destination lists.
- A test endpoint enrolled in the intended network or roaming-client identity.
- Wireshark on that endpoint, or a capture point that can observe its traffic.
- A domain you are authorized to use for testing. The original report used `kali.org` and `forbescollege.edu.np`; treat these as historical examples with no guaranteed current status.
- An allowed control domain for comparison runs.
- Storage for `.pcapng` files, plus a log of test date, device, network, and policy conditions.

Dashboard labels move between Umbrella releases. Follow the equivalent controls in your tenant rather than expecting identical menu names.

## Step 1: Configure a test block policy

1. **Confirm scope.** Pick the endpoint and identity that should receive the rule. Never demonstrate on a production-wide policy.
2. **Register the network if needed.** For network-based identity, add the public address in the dashboard; an unstable IP may require an update. Endpoint enrollment is separate from this step when using a roaming-client identity.
3. **Install or verify the roaming client.** Use your organization's deployment instructions, then confirm the client is active and bound to the intended Umbrella identity. Installation alone does not prove policy applies.
4. **Create the destination list.** In the dashboard (original report: **Policies → Destination Lists → Global Block**), add your authorized test domain and save.
5. **Attach the list to a policy.** Verify the policy is enabled, targets the test identity, and applies the block action to that list. A saved list on an unused policy changes nothing.
6. **Account for caches.** Existing DNS answers may persist on the endpoint, browser, client, or resolver. Plan to clear them before testing (see Step 2).
7. **Record a baseline.** Confirm working DNS and connectivity first, using the control domain or before the block takes effect. A recorded baseline keeps later failures from being misattributed to the policy.

## Step 2: Capture the test traffic

### Before you capture

Log these details per run: date/time (with time zone), OS, network and interface, roaming-client state and expected identity, test domain plus control domain, browser or command used, and any cache flushes performed.

Stale caches corrupt results. On Windows, an authorized user runs:

```text
ipconfig /flushdns
```

This clears only the Windows DNS client cache. Browser, roaming-client, and upstream resolver caches need their own steps; on other systems use the platform's documented procedure.

### Wireshark procedure

1. Select the interface carrying the endpoint's traffic. Verify against interface counters or a short test capture.
2. Start with **no capture filter** on the first run. A narrow BPF filter can silently drop the exact traffic you're trying to find before you know which resolver path is in use.
3. Begin capturing **before** any request.
4. Trigger one lookup for the blocked domain, then open it in the browser if testing block-page behavior.
5. Repeat with the control domain, in a separate capture or cleanly separated time window.
6. Stop and save as `.pcapng` with a descriptive name, e.g. `umbrella-block-test-2024-07-20.pcapng`.
7. Never edit the original capture. Share only redacted copies.

### Capture filters vs display filters

A **capture filter** (BPF syntax) decides what gets saved. `port 53` catches ordinary DNS but misses encrypted, tunneled, or locally handled traffic, so apply it only once you know which path carries the queries you need.

A **display filter** hides packets from view without deleting them from the file, and can be broadened again at any time. Use display filters while exploring; use capture filters when disk or privacy demands less data on the wire.

## Step 3: Analyze the capture

Start broad, then narrow down:

| Purpose | Display filter |
|---|---|
| All DNS packets | `dns` |
| Queries for one domain | `dns.qry.name == "example.com"` |
| All DNS responses | `dns.flags.response == 1` |
| Responses with a non-zero code | `dns.flags.response == 1 && dns.flags.rcode != 0` |
| Ordinary DNS over UDP or TCP | `udp.port == 53 \|\| tcp.port == 53` |
| HTTP redirect responses | `http.response.code == 302` |
| TLS ClientHello messages | `tls.handshake.type == 1` |
| SNI naming a block-page host, if present | `tls.handshake.extensions_server_name contains "block.opendns.com"` |

Replace `example.com` with your exact test domain. Empty results are not proof of a missing query: the lookup may have been cached, encrypted, tunneled, or seen on another interface.

### DNS analysis checklist

For every query/response pair:

1. **Name and type.** Is this the test domain? `A`, `AAAA`, or something else?
2. **Response code.** `NOERROR` alone proves nothing; check whether the answer section carries real records.
3. **Answer records.** Note `A`, `AAAA`, and `CNAME` values and TTLs, then compare against your control domain.
4. **Pairing.** Match transaction IDs, endpoints, and timestamps. Retries plus parallel `A`/`AAAA` lookups are normal.
5. **Path.** Record source/destination addresses, transport, and interface to tell stub resolvers from network resolvers.
6. **Follow-on traffic.** If a block page rendered, find the DNS lookup and requests it triggered. Over HTTPS, expect hostnames in TLS metadata only; full URLs and page content stay encrypted unless decryption is configured.

### Reading the block-page flow correctly

DNS decisions and HTTP redirects are different events. Depending on configuration, a blocked domain may yield an error code, a policy-specific answer, or an answer that leads to a block page plus extra lookups and requests; HTTPS adds its own certificate behavior on top.

Practical rules:

- Don't assume every block produces an HTTP `302`.
- Don't assume the block-page hostname is identical across deployments.
- Confirm redirects from actual HTTP responses in the capture; the `http` filter cannot read encrypted HTTPS content.
- Cross-check against Umbrella's activity logs when you have access.

## Results

### What the original lab documented

The July 2024 screenshots below record these observations:

| Observation | Evidence |
|---|---|
| `www.kali.org` and `forbescollege.edu.np` rendered Umbrella block pages citing category **Block List** | Figures 9 and 10 |
| Block-list entries existed for both domains (3 total, action: Blocked) | Figure 5 |
| Capture ran on the Wi-Fi interface with `dns` and later HTTP/TLS display filters applied | Figures 6–8, 12, and 13 |
| Follow-on traffic included requests tagged with OpenDNS session identifiers (`/s/block.opendns.com/?x=OpenDNS-SessionId...`) receiving HTTP `302 Moved Temporarily`, plus parallel TLSv1.3 connections | Figure 13 |

Exact response codes, answer addresses, and timings are not visible in the included figures. Fill the worksheet from your own run:

| Test | Query observed? | DNS response code | Answer / CNAME | Follow-on request or page | Evidence (frame numbers) |
|---|---|---|---|---|---|
| Blocked test domain | | | | | |
| Allowed control domain | | | | | |

A solid result pairs policy configuration and client identity with a fresh query, its matching response, and the control comparison. Report observations first (codes, records), then interpretation.

## Troubleshooting

| Symptom | Likely causes | Checks |
|---|---|---|
| No DNS packets appear | Wrong interface; cached lookup; encrypted DNS; roaming-client tunnel; capture started late | Verify interface counters; start before the lookup; clear caches appropriately; inspect client/resolver config. |
| Domain still resolves normally | Policy not attached or enabled; wrong identity; propagation delay; cached answer; domain typo | Check the endpoint's effective identity and policy, exact list entries, and policy status; retest fresh; consult Umbrella activity logs. |
| DNS response visible but no block page in browser | Error-style policy response instead of redirect; browser cache; HTTPS behavior; network issue | Inspect the actual response and policy config. A missing page is not proof the DNS policy failed. |
| Block page shows, but no HTTP 302 in capture | Page delivered over HTTPS or a non-redirect flow | Check DNS/TLS metadata and verify the event in Umbrella logs; expect encrypted content by default. |
| Only some clients blocked | Divergent identities, roaming-client state, IPv4/IPv6 paths, or resolver config | Compare identity and DNS setup on working vs failing clients; test `A` and `AAAA` separately. |
| Repeated queries or inconsistent results | Retries, parallel record types, caches, network roaming, multiple resolvers | Log timestamps, record types, interfaces, client state, and policy identity for every run. |

## Security, privacy, and limitations

- Capture the minimum traffic needed, only with authorization. Captures can carry names, IP addresses, session metadata, and application data.
- DNS filtering governs name resolution; it is not a blanket ban on connecting to an address. Broader policies may need other controls.
- Document DoH/DoT, VPNs, proxies, browser caches, IPv6 quirks, and app-specific resolvers as limitations affecting what the capture can show.
- This method demonstrates behavior in one environment. It cannot establish that Umbrella uses DPI or IP blocking without separate experiments.
- Redact identifying information and unrelated traffic from screenshots and `.pcapng` files before publishing.
- Use filtering for authorized organizational or classroom policy. This README does not cover evading an organization's security controls.

## Original report screenshots

The 14 PNGs below are extracted from the original report in document order. Click a preview to open the full-size image. They are unredacted copies and may show device, network, or account details.

<details>
<summary>View all 14 images</summary>

### Umbrella configuration

#### 1. Forbes College logo
[![Forbes College logo](docs/screenshots/01-forbes-college-logo.png)](docs/screenshots/01-forbes-college-logo.png)

#### 2. Cisco Umbrella sign-in page
[![Cisco Umbrella sign-in page](docs/screenshots/02-umbrella-login.png)](docs/screenshots/02-umbrella-login.png)

#### 3. Network identity configuration
[![Network identity configuration](docs/screenshots/03-network-identity.png)](docs/screenshots/03-network-identity.png)

#### 4. Roaming-client status
[![Roaming-client status](docs/screenshots/04-roaming-client-status.png)](docs/screenshots/04-roaming-client-status.png)

#### 5. Global Block destination list
[![Global Block destination list](docs/screenshots/05-global-block-list.png)](docs/screenshots/05-global-block-list.png)

### Wireshark session

#### 6. Wireshark capture screen
[![Wireshark capture screen](docs/screenshots/06-wireshark-capture-screen.png)](docs/screenshots/06-wireshark-capture-screen.png)

#### 7. Wireshark interface selection
[![Wireshark interface selection](docs/screenshots/07-wireshark-interface-selection.png)](docs/screenshots/07-wireshark-interface-selection.png)

#### 8. Capture start control
[![Wireshark capture control](docs/screenshots/08-wireshark-capture-control.png)](docs/screenshots/08-wireshark-capture-control.png)

### Block evidence

#### 9. Block page for kali.org
[![Umbrella block page for kali.org](docs/screenshots/09-blocked-kali-org.png)](docs/screenshots/09-blocked-kali-org.png)

#### 10. Block page for Forbes College
[![Umbrella block page for Forbes College](docs/screenshots/10-blocked-forbes-college.png)](docs/screenshots/10-blocked-forbes-college.png)

### Capture analysis

#### 11. Stop-capture control
[![Wireshark stop-capture control](docs/screenshots/11-stop-capture.png)](docs/screenshots/11-stop-capture.png)

#### 12. Wireshark display filter
[![Wireshark display filter](docs/screenshots/12-wireshark-display-filter.png)](docs/screenshots/12-wireshark-display-filter.png)

#### 13. HTTP/TLS traffic analysis
[![Wireshark traffic analysis](docs/screenshots/13-wireshark-traffic-analysis.png)](docs/screenshots/13-wireshark-traffic-analysis.png)

#### 14. DNS response analysis
[![Wireshark DNS response analysis](docs/screenshots/14-dns-response-analysis.png)](docs/screenshots/14-dns-response-analysis.png)

</details>

## Glossary

| Term | Meaning |
|---|---|
| DNS | Domain Name System; resolves names such as `example.com` into records, including IP addresses. |
| DNS resolver | The service that answers queries with records or error codes. |
| Destination list | A domain set an Umbrella policy uses to apply allow or block actions. |
| Roaming client | Endpoint software applying Umbrella policy away from a protected network, subject to its status and configuration. |
| Capture filter | BPF syntax deciding which packets get saved during capture. |
| Display filter | Wireshark expression controlling which saved packets are shown right now. |
| `A` / `AAAA` | Record types carrying IPv4 / IPv6 addresses. |
| CNAME | Alias record pointing one name at another. |
| DoH / DoT | DNS over HTTPS / TLS; encrypted transports that make queries look like ordinary web or TLS traffic. |
| SNI | TLS Server Name Indication; a hostname occasionally visible in the handshake, depending on protocol and configuration. |
| TTL | Time to live; how long a DNS record may be cached. |
| PCAPNG | Standard packet-capture format supported by Wireshark. |

## Repository contents

| File | Description |
|---|---|
| `README.md` | Lab procedure, analysis guide, and reporting notes (this file). |
| `Ciscoumbrella-bysujal.docx` | Original project report with setup and capture screenshots. |
| `docs/screenshots/` | 14 PNG images extracted from the report. |

## References

- [Cisco Umbrella](https://umbrella.cisco.com/)
- [Cisco Umbrella documentation](https://docs.umbrella.com/)
- [Wireshark downloads](https://www.wireshark.org/download.html)
- [Wireshark User's Guide](https://www.wireshark.org/docs/wsug_html_chunked/)
- [Wireshark display-filter reference](https://www.wireshark.org/docs/dfref/)
- [Kali Linux](https://www.kali.org/) and [Forbes College](https://forbescollege.edu.np/) — domains cited in the original report as test examples; their current policy status is not asserted here.
