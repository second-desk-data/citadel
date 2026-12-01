# Bulwark Detection Pack

I put this pack together after the FBI published its alert on ARTEX in November 2026. The alert describes how agent driven intrusions actually look in logs, and every rule here watches for one of those published behaviors. Nothing in this pack touches a network or another machine. The rules read logs you already collect.

## What is in the pack

The sigma folder holds five rules in Sigma format, which most log platforms can convert into their own rule language. It also holds a correlation form of the burst rule for tooling that counts events between rules rather than inside one rule. Use one form of that rule, never both, or every burst alerts twice.

1. artex_user_agents.yml watches for the published user agent strings of ARTEX style agent tooling in web logs.
2. failed_attempt_burst.yml watches for one source piling up failed login or authorization responses in a short window.
3. ai_service_egress.yml watches for servers reaching out to AI service domains they have no business calling.
4. sourcemap_download.yml watches for source map files being downloaded from the public site.
5. jwt_alg_none.yml watches for tokens that declare the algorithm none arriving at the service.

The queries file in this folder carries the same five hunts as ready to run searches for common log tools, plus the one hunt a single rule cannot express, a source map download followed by calls to internal API routes from the same source.

## What each rule catches and what to do when it fires

**The user agent rule** catches agent tooling identifying itself in your web logs. It is a scouting sign. When it fires, note the source address and the addresses it asked for, and check whether anything it touched answered with data. On its own it is not a break in.

**The failed attempt burst rule** catches the iteration pattern. Agents try a door, adjust a little, and try again, dozens of times in minutes. When it fires, block or throttle the source at the edge, confirm the targeted accounts are still locked to their owners, and look for any success mixed into the failures. One success after forty failures is the whole story.

**The AI service egress rule** catches a compromised server phoning out to the services an agent brain runs on. The FBI lists this as a sign to hunt for. When it fires, identify the process making the calls before you cut anything off. A server you own that runs approved AI tooling belongs on an allow list. A server with no such tooling that starts calling AI domains at 3 in the morning is a host to isolate and examine.

**The source map rule** catches the first half of a known habit, reading your source to learn your internal routes. When it fires, pair it with the sequence search in the queries file. If the same source went on to call internal routes, treat the matter as active probing and review what those routes return.

**The alg none rule** catches somebody testing whether your service accepts unsigned tokens. When it fires, the first job is confirming your service rejected the token. The second job is finding every place tokens are verified and confirming none of them accept the algorithm none. The token check in the Bulwark server inspects your configuration for exactly this.

## Honest limits

These rules watch for published behavior. A careful intruder who changes user agent strings and slows down will slip some of them, which is why the pack pairs with the audit and the canaries rather than standing alone. Tune every threshold against your own traffic for a week before you page anyone on a hit. A rule that cries daily gets ignored, and an ignored rule is worse than none.
