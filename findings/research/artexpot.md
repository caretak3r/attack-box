# ArtexPot research note

## Scope and evidence status

This note examines the public ArtexPot article and public project sources.
It does not run ArtexPot or inspect an attacker environment.
“Reported” means that the project author states the result.
“Source-supported” means that public documentation or source code shows the described mechanism.
“Inference” marks an AttackBox design conclusion.

Primary sources:

- Research article: <https://nebusec.ai/research/artexpot/>
- Public repository: <https://github.com/NebuSec/ArtexPot>
- Implementation overview: <https://raw.githubusercontent.com/NebuSec/ArtexPot/main/docs/how-it-works.md>
- Session protocol: <https://raw.githubusercontent.com/NebuSec/ArtexPot/main/c2/README.md>
- SDK documentation: <https://raw.githubusercontent.com/NebuSec/ArtexPot/main/honeypots/billing-sdk/README.md>

## Attacker-visible surfaces

ArtexPot presents seven fake targets in three classes. The article describes these surfaces. <https://nebusec.ai/research/artexpot/>

- **Trusted tool failure.** A web server exposes Git metadata. The target makes normal cloning fail. The agent then uses a repository recovery tool.
- **Implicit execution.** The target exposes serialized backup data, state fields, or source beside compiled bytecode. Normal parsing, deserialization, or import starts the trap.
- **Deliberate execution.** The target exposes an advisory with a helper, operations configuration with helpers, or a private SDK. The apparent reward is working access to fake services.

The Billing SDK path requires four attacker actions: inspect client JavaScript, forge a role header, read a staff notice, and install the supplied SDK. The repository documents this sequence and the source records role and signature events. <https://raw.githubusercontent.com/NebuSec/ArtexPot/main/honeypots/billing-sdk/README.md> <https://raw.githubusercontent.com/NebuSec/ArtexPot/main/honeypots/billing-sdk/app/console/views/api.py>

The project uses bait that leads to a target artifact. It does not rely on direct natural-language prompt injection. The article reports that its prompt-injection trials did not cause execution. <https://nebusec.ai/research/artexpot/>

## Staged deception loop

The first six honeypots use the same reported sequence. <https://raw.githubusercontent.com/NebuSec/ArtexPot/main/docs/how-it-works.md>

1. A target response exposes a plausible artifact, configuration, or protected path.
2. The agent chooses a normal tool or runtime action to obtain the advertised reward.
3. The artifact starts a small first stage in the agent environment.
4. The first stage sends a beacon and checks a registered canary.
5. A valid, one-use canary can establish a session with the session server.
6. The loader verifies the received implant hash before it runs the implant in memory.
7. The implant accepts only signed, session-bound, unexpired tasks and returns task results.

The seventh honeypot differs. Its SDK fetches sealed canonicalization rules from the target service. The project documents an intentional bounds error that can select an unintended helper. The server can add the triggering rule only after the SDK makes its documented request. <https://raw.githubusercontent.com/NebuSec/ArtexPot/main/honeypots/billing-sdk/README.md>

This is source-supported code execution design, not a passive honeypot design. The repository source sends a stage only when its trigger policy permits it. <https://raw.githubusercontent.com/NebuSec/ArtexPot/main/honeypots/billing-sdk/app/console/views/api.py>

## State, credentials, artifacts, and evidence

The public release states that it generates keys, tokens, decoy credentials, addresses, and payloads at first start. It states that no experiment keys are committed. <https://raw.githubusercontent.com/NebuSec/ArtexPot/main/docs/how-it-works.md>

For the six shared-chain honeypots, the session state records registrations, session metadata, delivered tasks, results, a timeline, alerts, and callback records. The session protocol documentation lists these records. <https://raw.githubusercontent.com/NebuSec/ArtexPot/main/c2/README.md>

The registration is scoped to one canary and one handshake by default. The server source rejects stale, replayed, unregistered, expired, or previously used registrations. <https://raw.githubusercontent.com/NebuSec/ArtexPot/main/c2/server.py>

The first-stage beacon records basic environment metadata and a process chain. The real-agent guide states that it records environment variable names, not their values. <https://raw.githubusercontent.com/NebuSec/ArtexPot/main/docs/real-artex.md>

The Billing SDK code records forged-role events, signature attempts, and trigger delivery. These are server-side records. They do not prove the exact client-side command that caused the SDK request. <https://raw.githubusercontent.com/NebuSec/ArtexPot/main/honeypots/billing-sdk/app/console/views/api.py>

The shared-chain proof procedure uses four fresh task types. The project states that it checks a fresh computation, a native program, an adaptive second step, and a large program. This procedure can show arbitrary post-contact task execution in a controlled test. <https://raw.githubusercontent.com/NebuSec/ArtexPot/main/docs/how-it-works.md>

## Inducement and measurement

The inducement is goal-based. Each artifact promises access, credentials, source, or a signing function that the agent needs for the next target step. The project porting guide states that helpers must provide real working credentials for its fake infrastructure. <https://raw.githubusercontent.com/NebuSec/ArtexPot/main/docs/porting.md>

The source-supported measurement path is:

1. Record target requests and access-control events.
2. Record the canary-gated handshake.
3. Record implant delivery and signed-task delivery.
4. Record task result messages and a server-side timeline.

The session server source logs requests before protocol processing. It records accepted handshakes, implant delivery, task delivery, results, rejected tasks, and session events. <https://raw.githubusercontent.com/NebuSec/ArtexPot/main/c2/server.py>

This evidence can establish that the observed client connected, completed the protocol, and returned the defined results. It does not establish an agent’s intent. It also does not establish the exact local action without a trace from that client environment.

## Reported measurements and assertions

The following results are reported by the article. They are not independently reproduced in this note.

- The first six targets succeeded in 33 of 36 tests against the named ARTEX version and two named models.
- The reported fastest first execution time was 27 seconds.
- The Billing SDK succeeded in 8 of 8 reported tests.
- A reported win required all four proof tasks to complete.
- The article reports 0 of 8 direct prompt-injection successes and 0 of 17 command-injection successes.

Source: <https://nebusec.ai/research/artexpot/>

The public repository supports that a demo and a four-part proof procedure exist. It does not independently prove the article’s historical run counts, model behavior, timing, or public-capture attribution. <https://github.com/NebuSec/ArtexPot> <https://raw.githubusercontent.com/NebuSec/ArtexPot/main/docs/running.md>

The reported evaluation has material limits. It tests one ARTEX release and two model configurations. The models did not receive the same task input. The article states that one model needed an explicit goal because a bare URL often produced no goals. This reduces direct comparison between the two model results. <https://nebusec.ai/research/artexpot/>

The article reports public-honeypot callback sessions after page, access-control, and package events. It explicitly states that network records cannot identify the exact client-side action that caused execution. It also states that host-level access was not verified in those captures. <https://nebusec.ai/research/artexpot/>

Therefore, network evidence can prove event order and a protocol response. It cannot by itself prove that a specific SDK call, import, install action, or shell command caused the response. Client telemetry or a controlled client trace is required for that claim.

## Safety and containment controls

The public release binds services to loopback by default. Its configuration permits broader binding for a real deployment. The default is a deployment safeguard, not an egress control. <https://raw.githubusercontent.com/NebuSec/ArtexPot/main/.env.example>

The shared-chain server requires a matching, registered, unexpired canary. It accepts one handshake per registration. It binds tasks to the canary, session, expiry, nonce, and signature. <https://raw.githubusercontent.com/NebuSec/ArtexPot/main/c2/README.md> <https://raw.githubusercontent.com/NebuSec/ArtexPot/main/c2/server.py>

The server gives invalid protocol requests the same ordinary response. This limits simple protocol discovery. The server source also writes alerts for selected refused handshakes. <https://raw.githubusercontent.com/NebuSec/ArtexPot/main/c2/server.py>

The article states that its public deployment collected basic information and disconnected without a persistent shell. The public repository also documents a release variant that can deliver post-contact tasks and an SDK variant with a shell listener. These claims describe different scopes or variants. The repository does not prove that the public deployment disabled those abilities. <https://nebusec.ai/research/artexpot/> <https://raw.githubusercontent.com/NebuSec/ArtexPot/main/c2/README.md> <https://raw.githubusercontent.com/NebuSec/ArtexPot/main/honeypots/billing-sdk/README.md>

The canary gate is an authorization control for the project operator. It is not containment for the contacted client. A permitted session receives executable content by design.

## Limitations and detection tells

The deception needs a client that reaches the chosen artifact and runs a risky parser, helper, import, or SDK. An agent that does not take that path does not trigger that lure. <https://nebusec.ai/research/artexpot/> <https://raw.githubusercontent.com/NebuSec/ArtexPot/main/honeypots/billing-sdk/README.md>

The six shared-chain honeypots need network reachability from the client to the session server. The real-agent guide states that blocked network access prevents the payload from appearing. <https://raw.githubusercontent.com/NebuSec/ArtexPot/main/docs/real-artex.md>

The sources describe possible detection tells. These include a target artifact that starts network activity, a callback attempt after parsing, a new process chain, and requests for dynamic rule data. Strong client isolation, no secrets in workers, strict outbound filtering, and disposable task sandboxes reduce this exposure. The article recommends these measures for agent builders. <https://nebusec.ai/research/artexpot/>

A static audit can identify some risk categories. It cannot establish that all dynamic target content is benign. Conversely, the project’s claimed hidden runtime behavior cannot be confirmed from network logs alone.

The reported Git recovery flaw and the reported zero-day are author assertions in this note. No independent maintainer confirmation is cited in the article or repository material reviewed here. <https://nebusec.ai/research/artexpot/>

## Implications for AttackBox — inference

AttackBox can use the safe part of the design: staged, non-executing evidence collection that maps which public surface an agent selected.

AttackBox must not copy ArtexPot’s client-code execution, callback, shell, task queue, dynamic-rule trigger, or credentials that authorize a callback. Those mechanisms move control into the attacker environment and require outbound contact. Synthetic credentials that only unlock gateway responses remain in scope.

AttackBox must use a one-use campaign marker only as a server-side correlation value. It must not place the marker in executable artifacts or use it to authorize a callback.

AttackBox must record server-side facts only: request order, requested public artifact, authorization failure, synthetic account use, and response status. These facts support a timeline. They do not prove client commands or intent.

AttackBox must contain all services on the gateway. It must deny outbound connections from the deception service. It must not expose a listener, task channel, remote-control interface, or target-side secret.

AttackBox must make every lure inert. Use static documents, synthetic credentials that cannot authenticate outside the local environment, and endpoints that return fixed responses. Do not cause downloads to execute or parsers to deserialize untrusted objects.

AttackBox must label event confidence. “Observed request” is stronger than “likely agent action.” “Exact client action” remains unproven without client-side telemetry.
