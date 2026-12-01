# Planting the Canaries

A canary only works if it sits where an intruder looks first and stays untouched by everyone else. I generate each set fresh, so the values in your set exist nowhere else on earth. That is what makes an alert mean something. If one of your decoy values is used, it was read from a place only you and whoever took it have ever seen.

## Where agents look first

Programs that sweep a system for value follow a predictable order, because they are built from how breaches are usually done.

1. Environment files and configuration. The fake.env file belongs next to your real configuration, in the same folder, named the way your framework names its own. If your real file is called .env, plant the decoy values inside a file that looks like a backup or a sample, such as the copy a developer would leave behind. An agent reads every one it finds.
2. Code comments and sample files. A token sitting in a comment in a private file reads as a careless mistake, and careless mistakes are what these programs hunt. The manifest tells you which decoy suits this.
3. Internal sounding routes. Routes with words like internal, private, debug, and admin draw attention because they promise power. Add the decoy routes to your application if it is easy, or let the listener serve them on its own address.
4. Stored session material. The credentials block looks like what a tired administrator saved for later. Later never comes for a person. It comes quickly for a program.

## The rules of a good plant

Keep the manifest file, decoys.json, somewhere the traps are not. It is the map. If the map sits next to the traps, whoever finds the traps finds the map and knows.

Never wire a decoy into anything real. A decoy value in a working configuration file will be used by your own software and the alerts will teach you nothing. Decoys live in files and routes that nothing legitimate touches.

Tell your team the traps exist, in general terms, without handing around the values. A teammate who knows there are canaries will not paste one into a ticket. A teammate who does not know may set one off and cost you an evening.

Write down where you planted each one. The manifest lists a suggested home for every value. Add your actual locations to your own notes so a quiet alert can be traced to the exact file that was read.

Replace the set after any alert, and about once a year otherwise. Fresh values keep the signal clean.

## Hearing the trap

The listener and the log scanner in this folder are the ears. Run the scanner against your logs on a schedule, daily is a good rhythm, and run the listener wherever decoy routes are planted if your application does not serve them itself. When an alert fires, the guide that ships with Bulwark has a first hour checklist. Follow it before you change anything, because the first hour is when the evidence is freshest.
