# The Bulwark Guide

This guide takes you from a fresh copy of Bulwark to a defended site in four passes. Run the audit. Fix what it finds, in its order. Install the watch. Plant the bait. The last section is the one to keep close, what to do in the first hour when an alert fires.

Everything here runs on your own machines against your own systems. The only traffic Bulwark creates is plain read only requests to addresses you give it.

## Pass one, run the audit

You need Python 3. Nothing else. No accounts, no keys, no installation step beyond having the files.

Open a terminal in the Bulwark folder and run the full report against your site.

```
PYTHONPATH=server/src python3 -m bulwark defense_report https://your site address
```

The report prints as structured text you can save to a file. Read the summary first, then the fix list. The fix list is ordered the way the FBI ordered the weaknesses in its ARTEX alert, because that order is the order an intruder profits from them.

1. Secrets in public code come first. A key sitting in a shipped script file is already gone. Rotate it, do not just remove it, because removal does not unpublish what was copied.
2. Routes that answer with no login come second. Decide for each one whether the public truly needs it. Protect or remove the rest.
3. Token settings come third. If the report shows the algorithm none accepted, signature checks off, or tokens that never expire, fix those before anything cosmetic.
4. Source maps come fourth. Stop publishing them with the production build.
5. Console exposure comes fifth. If the audit finds an agent console answering on a public address, that is the most urgent item on your list whatever its position. Take it off the public address the same day.
6. Headers come last. They matter, and they are quick, and they are not where a break in starts.

You can also run any single check on its own by naming it, for example secret_scan in place of defense_report. If you use agent tools, start the server with no arguments and it speaks MCP on stdio, with the seven checks as tools.

To include a token or a token configuration in the same report, hand it over with the token option.

```
PYTHONPATH=server/src python3 -m bulwark defense_report https://your site address --token "paste one token or one configuration object"
```

## Pass two, fix and rerun

Work the fix list top to bottom. When you believe a pass is done, run the audit again. The second report is the proof. Keep both reports. The pair shows what was open, what you closed, and when, which is exactly the record an insurer, a client, or a regulator asks for after an incident.

## Pass three, install the watch

The detection folder holds five rules in Sigma format and a queries file with the same hunts as ready to run searches.

If your log platform accepts Sigma, convert the rules with your usual tooling and load them. If it does not, open the queries file and schedule the searches directly. Either way, tune before you trust. Run every rule against a week of your own logs and look at what fires. Your developers will trip the source map search. Your own testing will trip the user agent rule. Tag the known sources, set the failure burst threshold above your normal login noise, and scope the AI service rule to servers rather than every workstation. A week of tuning buys you rules that mean something when they speak.

Keep the sequence search from the queries file on a schedule as well. It joins a source map download to later calls to internal routes from the same address, and that join is the closest thing in this pack to catching the attack in the act of learning your system.

## Pass four, plant the bait

Generate a fresh set of canaries.

```
python3 canary/canary_gen.py a folder of your choice
```

The generator writes four files. The planting guide in the canary folder explains where each piece goes and why. The short version is, environment and configuration files first, code comments second, internal sounding routes third, stored session material fourth. Guard the decoys.json file. It is the map to every trap you own.

Then set up the ears. If your application serves the decoy routes itself, run the scanner against your logs daily.

```
python3 canary/canary_listener.py scan path/to/decoys.json path/to/alerts.log path/to/access.log
```

If nothing serves the decoy routes, run the listener and point the routes at it.

```
python3 canary/canary_listener.py serve path/to/decoys.json 8899 path/to/alerts.log
```

Alerts land in the alert file as one structured line each, and they never carry a full decoy value, so the file is safe to forward to whoever helps you respond.

## The first hour when an alert fires

An alert means something read a file or called a route that nothing legitimate touches. Treat it as real until you prove otherwise, and move in this order.

1. Do not wipe, restart, or clean anything yet. The logs and the machine state are the evidence, and the first cleanup destroys both.
2. Write down the alert time, the decoy involved, and where that decoy was planted. The planting place tells you what the intruder reached.
3. Pull the logs around that time. Your web logs, your auth logs, and the alert file itself. You are looking for what else the same source address did, before and after the trip.
4. Run the sequence search and the failed attempt search from the queries file against the surrounding hours. You want to know whether this was one probe or a campaign.
5. Cut the intruder off at the edge. Block the source addresses at the firewall or the load balancer, and revoke sessions for any account the logs show being touched.
6. Rotate the real credentials that live near the planted decoy. If the decoy sat in a configuration folder, every real secret in that folder is suspect.
7. Run the Bulwark audit again and compare it against your last clean report. Anything new on the list is a door to close before anything reopens.
8. Only after the evidence is saved and the doors are closed, clean and rebuild the affected systems.

Then write the incident down while it is fresh, what fired, what you found, what you changed. That page, plus the before and after audit reports, is your proof that you watched, caught, and answered.

## What Bulwark does not do

It does not patch your systems, and no tool honestly can from the outside. It does not prove a negative. A clean report means the published weaknesses of this attack were not found on the day it ran, at the address you gave it. Keep running it after every release, keep the rules tuned, and replace the canaries after any alert. Defense is a rhythm, not an event.
