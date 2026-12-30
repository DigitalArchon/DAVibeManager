# DA Vibe Manager manual

This is the full guide. For what DA Vibe Manager is and how to install it, see the
[README](README.md).

> **Beta.** DA Vibe Manager is beta software: expect rough edges, and use it at your own risk.

## Contents

- [First start](#first-start)
- [AI providers](#ai-providers)
- [Chats](#chats)
- [What it hands over](#what-it-hands-over)
- [How deep a change goes](#how-deep-a-change-goes)
- [What it costs](#what-it-costs)
- [Which host runs the model](#which-host-runs-the-model)
- [Keeping your apps up to date](#keeping-your-apps-up-to-date)
- [Removing an app](#removing-an-app)
- [Starting an app again, cleanly](#starting-an-app-again-cleanly)
- [Sharing an app](#sharing-an-app)
- [Backups](#backups)
- [Your other computers](#your-other-computers)
- [The sandbox](#the-sandbox)
- [How it stays safe](#how-it-stays-safe)
- [Running from source](#running-from-source)
- [On Omarchy](#on-omarchy)

## First start

DA Vibe Manager lives in your system tray, with a small window for its chats. If Podman isn't
installed yet, the first screen says so and offers **Install Podman**: the app's own install
command for your distribution, shown in full, run as administrator once you enter your password
in your desktop's prompt (the app never sees it). You can also copy the command into a terminal.

Paste your NanoGPT API key on the first screen and that's it: the key goes to your system's
keyring (GNOME Keyring or KWallet), never into a file or the sandbox. Without a secure keyring the
app keeps no key at all, rather than one in a plain file, and says what to install; a key pasted
with a space or a line break in it is refused, without being repeated back. The first start prepares
the sandbox, which takes a few minutes. In Settings you can choose to have it start with your
computer. With 4 GB of memory, set the sandbox to 2 GB and 2 CPUs (Settings → The sandbox).

Started with your computer, the app may come up before your keyring is unlocked. It never asks a
locked keyring for its password by itself (each such prompt stays on the screen until it is
answered, after the app has gone too): the window opens all the same, says your key can't be read
yet, and carries on by itself once the keyring opens. Press **Unlock** to have your desktop ask for
the keyring's password, once. A keyring that hasn't answered within two seconds is taken as locked:
nothing in the app ever waits on the keyring for longer than that.

Using Anthropic, or another provider, instead of NanoGPT? Follow the first screen's link to
**Settings → AI providers** ([below](#ai-providers)).

The window opens at the size you last left it (and never larger than your screen); a build's
buttons (**Try it first**, **Install**) stay in view while any of its card is. The window uses your
system's WebKitGTK. Without it, or with no graphical display, DA Vibe Manager
opens in your web browser instead and says what to install. You can also choose the browser for
good under **Settings → This app** (it applies from the next start). The browser is opened on a
link that works once, for a couple of minutes, and only for you: what a browser is opened with can be
seen by anyone else logged in to the computer, so the window's key is never in it. If you close the
tab, open DA Vibe Manager again from its menu entry for a new one.

**Quit** (in the tray's menu, or closing the window where there's no tray) always ends the app, even
with a backup, an install or an attestation still under way: what they were doing is left, never
finished later. The app never waits on anything for good: a drive or network share that hasn't
answered in ten seconds is taken as gone, and every Stop or Cancel gives you back control within
a few seconds.

Where your desktop would show a tray icon but the AppIndicator library the icon needs isn't
installed (KDE on CachyOS, say), a notification says so once, with the package to install; until
then, closing the window quits the app.

## AI providers

**Settings → AI providers** lists the providers the app can use, each with what its address says it
is, whether the assistant runs on it, and whether its key is stored. **Add NanoGPT**, **Add
Anthropic**, **Add other (OpenAI-compatible)** and **Add other (Anthropic-compatible)** open a form
with the addresses filled in where the button knows them: a name, a chat address (OpenAI's chat
completions: for second opinions, the vision helper, and the assistant's models other than Claude),
the assistant's address (Anthropic's Messages API, for its Claude models, or every model of a provider
with no chat address), which header its key goes
in, and the key, which goes to your keyring. **Save & test** saves it and lists its models. **Edit**
changes one, **Remove** removes it and its key.

A key goes only to the addresses it was typed for. Change an address without typing the key again
and Settings asks whether to send the saved key there: **No** is the default, and is remembered
(the provider says the key isn't sent there, with **Ask again**). A key that would cross your network
over plain `http://` to another machine is asked about too, and No saves nothing.

**Add Tinfoil** and **Add Chutes** are there too (both preliminary). A provider is recognised from its
address, whichever button added it: a Tinfoil address typed by hand is Tinfoil's.

- **Tinfoil**: every model is end-to-end encrypted, sealed on this computer to Tinfoil's attested
  router, straight to Tinfoil (highest privacy), post-quantum where your computer can (the chat's
  label and Sandbox activity say "post-quantum", or "X25519 only"). Its attestation, Tinfoil's V3
  format, is checked on this computer, and nothing but inference.tinfoil.sh is contacted for it.
  Its key goes to inference.tinfoil.sh alone.
- **Chutes**: every model Chutes lists. Its `-TEE` models are always end-to-end encrypted to an
  attested Chutes instance, with partial privacy: the program that holds the key is Chutes' own
  signed library, not measured. Its other models aren't private: Chutes reads them. Its key goes to
  Chutes' own three addresses alone.

The model lists show each model's level of privacy: **highest** (NanoGPT's `private/` models and
Tinfoil's), **partial** (NanoGPT's `TEE/` models and Chutes' `-TEE` ones) or **not private**. A chat
moves only to a model at its own level or higher: one begun on a private model can't go on with a
Chutes `-TEE` model, or one begun on a `TEE/` model with an ordinary one; start a new chat for that.
The assistant's quick-task and picture models, and the reviewer, must be at its level or higher too
(and at the chat's): their pickers grey the ones that aren't.

**Settings → The assistant → Runs on** chooses the assistant's provider, and below it are that
provider's usual models (GLM 5.3, private GLM 5.3 and Claude Opus 5.5 on NanoGPT; Claude Opus 5.5 on
Anthropic; GLM 5.3 on Tinfoil; Kimi K3 (TEE) and GLM 5.3 on Chutes), or Something else for any of its
models. The vision helper, which describes pictures to a model that can't see them, and the reviewer,
which gives second opinions, can be on any provider with a chat address: their **Choose…** asks which
provider first. Web searches go through NanoGPT only:
on another provider the assistant doesn't search the web.

## Chats

Each chat starts with a choice, and keeps to it:

- **Help me fix or add a feature to an app**: pick one of your apps, or name one you use, and say
  how it should be better. The chat is about that app only, and everything it builds goes on it.
  **Improve this app** in My apps starts one too.
- **Get an app working on this computer**: an app it built doesn't start, crashes or looks wrong
  here, though it worked in the sandbox or on someone else's computer. Pick the app, say what you
  see, and the assistant looks into it on your computer, asking before every command: it runs the
  app and reads what it prints, and checks for what AppImages commonly trip on (FUSE, missing
  libraries, an older system library, graphics, Wayland). Nothing is built in this chat. When it
  knows why, it shows **What I found**, and **Fix the app's build with this** opens the app's own
  chat with it (you can change it first), where the build is fixed so the app works here and still
  works where it did. It helps with other problems on your computer too. **It doesn't work on this
  computer** in My apps starts one.

You can attach files and pictures to a message (📎, or drop them on the window): detailed
instructions, or a picture of how something should look. A picture opens first so you can black out
anything that shouldn't reach the AI (a name, an address, a key): drag over it, then **Attach**. The
black replaces those pixels before the picture leaves the window. Pictures go without their hidden
details (where and when they were taken). A picture that can't be cleaned of them (an iPhone's HEIC,
say) isn't attached: save it as JPEG or PNG first. While it builds, you can keep talking with it.

**Stop** ends the assistant's turn at once, also while the app is still getting ready for it (starting
the sandbox, fetching the app's source and putting your changes in, which can take minutes): that
part finishes by itself in the background, so the source is never left half made, and the next
turn uses it.

A link in a reply that isn't secure (plain `http://`, to anywhere but this computer or your own
network) is marked **⚠ not secure**, and opening it asks first, naming the whole address: the page
isn't encrypted, so anyone between you and the site can read it or change it on its way.

Here's how a build goes:

> *(Help me fix or add a feature to an app → "gThumb")*
>
> **You:** I really like using gThumb for my images, but I hate that I can't click and drag to
> zoom like in ACDSee.
>
> **It:** gThumb is open source, so I can probably add that for you. First, let me check which version
> you have. *(a card: "Check which version of gThumb you have", the command, **Run it** /
> **Don't run**)*
>
> **It:** You have 3.12.6. *(a card: Build "Drag a box to zoom" into gThumb?, with what it costs:
> **Yes, build it** / **First, tell me how big a change it is** / **No thanks**)*
>
> **It:** I've read gThumb's viewer code: it's a significant modification, a new tool in the
> image viewer, about four files. *(the card again, with the size: **Yes, build it** / **No thanks**)*
>
> … *Working in its sandbox · 37 steps · Now: ran ninja -C build · for 3 min · Busy compiling
> (cc1 ×4) · processor 98%* …
>
> **It:** Here it is, running: *(screenshot)* *(📦 gThumb 3.12.6-dvm1, **Try it first**,
> **Install**, and **What changed?**)*
>
> *A month later, from the tray:* **gThumb 3.12.7 is out. It includes security fixes.** *(In My
> apps: a summary of what's new, **What's new?** for the project's own change log, **Build 3.12.7
> with my changes**, or **Skip this version**.)* The app puts your changes into the new release
> and builds it by itself, from the saved patches and build script, one change at a time; only a
> change that no longer fits goes to the assistant, and the others are done already. Installing
> it replaces your gThumb in place, and **Go back** returns to the one before.

## What it hands over

- **An app**: an AppImage the app builds itself from the committed source, in a clean container,
  to check the build works without anything done by hand. It's installed where your apps live:
  the Omarchy menu on Omarchy, Gear Lever, or Shelly on Arch-based systems such as CachyOS, or
  else an entry in your apps menu.
  It sits next to your distribution's own copy, never over it. One app holds all your changes to it.
- **An add-on** for an app that loads them (an mpv script, a GIMP plug-in), copied into that
  app's folder. Never into a place that runs things at login or holds secrets, and a file of
  yours with the same name is kept.
- **Source code** with build notes, when an AppImage isn't practical.

Every build says what was tested in the sandbox and, just as plainly, what wasn't (your desktop
and theme, your other apps, real use), with a short checklist. **Try it first** runs it once
without installing it (a terminal program such as htop opens in a terminal window, as it does
from the menu), and **It works** / **Something's wrong** tells the assistant how it went.

## How deep a change goes

Almost anything can be changed, but the more deeply something is woven into your system, the
more problems a change can cause. Changing an ordinary app you open yourself (an image viewer, a
media player) is the easy case: the changed copy runs next to yours. Part of the desktop itself
(the file manager, the panel, settings) is possible, but other parts of the desktop keep using
the original, extras may not work, and every update needs a rebuild: the assistant says so
before it offers, and suggests a setting, an add-on or asking the project first, and such builds
come with a warning. Below the desktop (drivers, system services), it doesn't build at all.

## What it costs

Answering questions costs little, but building an app takes the AI many steps: on a model paid
per use, like Claude Opus, a simple fix can cost a few dollars and a big change $50 or more, and
nobody can tell which it is until the AI has read the app's code. So before a build, you can ask
it to find out first whether it's a simple fix, a significant modification or a major rewrite
(it reads the code, without building anything). Set a spending limit on your API key with your
provider (at nano-gpt.com for NanoGPT).

The status line shows about what the open chat has cost so far: the tokens it used, at
NanoGPT's listed prices (models a NanoGPT subscription includes count as $0; hover over it to see
what they'd cost without one).

The assistant is Claude Code, on a NanoGPT model: GLM 5.3 by default (included in a NanoGPT
subscription), or private GLM 5.3, Claude Opus 5.5 or any other in Settings; or on another provider
you add ([AI providers](#ai-providers)).

When a conversation grows long, the assistant summarises it and goes on. **Settings → The
assistant → Compact the conversation at** sets how long: 200K tokens by default, or 400K or 1M (the
usual models hold 1M). Every message sends the whole conversation so far, so a bigger size remembers
more but costs more each time on a model paid per use, and is slower. Settings warns when a model
holds less than the size chosen. A change applies from the chat's next message.

**Settings → The assistant → How hard it thinks** sets how long the assistant thinks before each
step: Low, Medium (the default), High or Max. Thinking longer can help with hard problems, but is
slower and, on a model paid per use, costs more: in a test of GLM 5.3 in Claude Code on four coding
tasks (November 2026, each twice at low and at high, scored by tests the model never saw), both
passed every test, and High took about four times as long. It applies to whichever model you
choose: GLM and other models get it as their reasoning level, Claude as its effort, and the
assistant's Claude Code in its sandbox runs at it too. A model that offers fewer levels gets the
nearest one (GLM 5.3 has no Medium, so Medium is sent as High). A change applies from the next
message.

With a private model, the chat is sealed end to end: on this computer, to an enclave whose
attestation has been checked, so NanoGPT passes it on without being able to read it. Everything of
the chat goes that way (its quick tasks and pictures too, and second opinions: the reviewer is private
too, or there's none), or not at all: a chat that ran on a private model can't be carried on with one in the clear,
since all of it would go along. Start a new chat for that. NanoGPT still sees how much is sent, and when.
Private GLM 5.3 can't see images, so private DeepSeek V4.1 Flash describes its screenshots for it,
sealed the same way (about a tenth of a cent a picture). If you chose Private GLM 5.3 before
0.1.0b9, nothing describes them yet: Settings says so, with a button to set it up.

A TEE model (NanoGPT's `TEE/` ones) runs in a trusted execution environment, but isn't sealed: what
goes to it passes NanoGPT's gateway in the clear. Before anything is sent to one, the app checks its
enclave's attestation, and checks it again every 15 minutes (on a clock that counts while the computer
sleeps):

- the Intel TDX quote, read from its own signed bytes, must bind the enclave's signing key to a fresh
  number of the app's;
- where NanoGPT has it, RedPill's gateway's own report too, asked for with another fresh number: its
  quote binds all the gateway's keys, those that sign each reply's record and its receipts, to that
  number;
- each quote must verify up to Intel's root, through certificates allowed to sign others, and be
  neither revoked nor a debug enclave, and Intel rates the machine's firmware;
- NVIDIA's signed verdict on the GPUs must be for the app's number, and pass.

Anything forged, revoked or made for another number is refused, and nothing is sent; so is evidence
the app can't read, and an attestation not done within three minutes (it may pass if tried again).
What couldn't be checked (no GPU evidence offered, GPUs the quote doesn't commit to, Intel's or
NVIDIA's service out of reach, a rating below up to date) makes the attestation partial, and the app says so, once a model,
with what was attested and what that leaves to someone's word (hover over the notice for what each shortfall costs):

- **RedPill's TEE gateway**, for most of NanoGPT's TEE models: the note says "TEE gateway attested".
  The gateway passes each request on to the machine that runs the model (in November 2026 Phala's,
  Fortanix's, NEAR AI's, 0G's, Tinfoil's router or Chutes'). That machine isn't attested by the app:
  that it is a verified TEE is the gateway's word, in each reply's signed receipt, so the attestation
  is partial ("the model's own enclave unchecked"). The GPU evidence NanoGPT's report carries is made
  for the app's number, but the gateway's quote doesn't commit to it, so it also says "GPUs not tied
  to the quote": they may be another machine's. A model whose own attestation NanoGPT can't give for
  the app's number (one relayed from Chutes for another, or one that took too long) is attested
  through that gateway alone, with "no GPU evidence" too, and a reply of it counts as verified only
  with a receipt that holds: one without is marked not verified.
- **Each instance**, for models Chutes answers (several Kimi, GLM and Gemma ones), each with its own
  GPUs, for the app's number. Chutes signs no replies, so nothing shows which instance answered:
  NanoGPT routes each request, and a model may be served elsewhere when its provider is busy. Where
  RedPill's gateway answers some of their requests instead (GLM 5.1 and 5.2, Kimi K2.6), the gateway
  is attested too, and their attestation is partial like the gateway's own models'; if NanoGPT
  couldn't give the gateway's report just then (an outage, a rate limit, an answer that can't be
  read), it says "RedPill's gateway unchecked". Receipt keys that say no time they expire, or one that
  isn't a whole number, are left unused ("receipt keys expired"); only keys past the time they say are
  refused.

The Tinfoil-hosted TEE models are refused: NanoGPT can't attest them for a fresh number. Some
have a private version, which is attested its own way.

After each reply has reached the assistant, the app fetches the record NanoGPT keeps of it, signed by
an attested key, and checks it is for the exact text that came back. (Since December 2026 NanoGPT takes
the price RedPill charged out of each reply after it was signed: the app works that price out, asking
nobody, and puts it back first, which proves nothing else was changed.) Where the gateway kept a signed
receipt, that too: for the same reply, served after this request was sent (so not an earlier reply
handed back), and saying the machine the reply came from was verified. That last part is the
gateway's word. The receipt's time is held to this computer's clock, give or take five minutes, so a
clock that is far out makes replies fail their check. The app's own requests to a TEE model are checked the same way: a second opinion, the
summary of what's new in an update, the review of an app you import, and a picture described for the
assistant. **☰ → Sandbox activity** lists them beside the assistant's requests and marks each: **TEE
verified**; **TEE signed, text not compared** (NanoGPT rebuilds that model's replies); **TEE ⚠ reply
not verified** (no record of it could be read, or NanoGPT changed it and whether that was only the price
couldn't be told, so nothing shows it came from the attested enclave);
or **TEE ⚠ check failed**: the reply doesn't match its record. Then the app says so, once for as long
as that model's replies keep failing, and attests the model again before anything more goes to it.
Hovering over a mark says what it means, what in it is the gateway's word, whether the reply's receipt
was read (a model attested by its own key is verified by that key's signature, with a receipt or
without), and that what was sent passed NanoGPT in the clear. The check never holds up or changes what
the assistant, or you, are given. Chutes signs no replies, so a reply it answers is marked not verified; one RedPill's gateway
answers instead is checked as any other.

**Settings → TEE models → Name the provider behind each TEE reply** (off by default) says who ran the
model, beside the reply's mark: "TEE verified · run by Phala", say. Each receipt names the gateway's
session with the machine that answered, and RedPill publishes that session's record, saying which
provider it is (Phala, Fortanix, NEAR AI, 0G, Tinfoil's router and others; the same model can be run
by different ones from one reply to the next). With the option on, the app fetches that record after
each reply whose receipt holds, and believes it only if it is exactly the record the receipt names.
This connects to `api.redpill.ai` directly, not through NanoGPT, so RedPill sees your computer's
internet address and that one of its models was used around then; only the session's id is sent,
never your messages or your key. A session's record is read once while the app runs (a session
serves a provider for about an hour), and is a few kilobytes to a few hundred. It is never fetched
for a model Chutes serves: each Chutes instance has a session of its own, about 3.4 MB for
`TEE/deepseek-v3.2`, and replies are spread across them, so it would be megabytes nearly every
message. What the record says is RedPill's word: the app doesn't check the machine it names.

What this doesn't prove: which software the enclave runs. No measurement of it is compared with a
published one, so what the attestation shows is genuine, current hardware holding a live key, bound
to the app's number, not what runs there. Nor what was sent: the record holds the request as NanoGPT
forwarded it. And where NanoGPT has no gateway report for a model, the receipt's keys aren't in the
quote ("receipt keys not in the quote", the attestation says): the quote binds the key that signs each
reply's record, while the receipt's own key is only published beside it, so the receipt's word that
the model was verified rests on NanoGPT's relay. (Since November 10 2026 every model RedPill's gateway
serves has that report.) For a chat nobody else can read, use a private model. What each kind of
model is sent, and what each attestation shows and leaves to someone's word, is set out in full in
[Security and privacy](docs/security-and-privacy.md#the-ai-models).

## Which host runs the model

NanoGPT runs an open model like GLM 5.3 on whichever of its many hosts it chooses. On a
subscription that's included, but it can be slow. **Settings → The assistant → Host for GLM 5.3**
lets you choose instead, with NanoGPT's own figures for each host (precision, whether it keeps
your prompts, where it is, how soon it starts answering and how fast it writes, its price):

- the fastest overall (what NanoGPT calls `:fast`);
- the fastest to start answering;
- the fastest writing;
- the cheapest;
- or one host you know is reliable. If that host is down, NanoGPT uses another, rather than
  stopping the assistant mid-build.

Only hosts at FP8 or better are used unless you untick it: lower precision is quicker but makes
more mistakes. **Any choice but NanoGPT's own is paid per use, even with a subscription**, at
the host's price plus NanoGPT's small fee. The status line counts it as paid. When NanoGPT's
bill for a reply shows it ignored your choice (the host was down), the app tells you.
Private, TEE and Claude models run where they run, so they have no host to choose.

## Keeping your apps up to date

My apps lists your apps by name, each with what you have installed and a badge when something
waits on you (a new version, a build to install, one that needs the assistant); click one to open
its card. The card shows the app's official source (GitHub, GitLab…), the release it's built on, and
your changes on top of it. While the sandbox runs, it asks each app's official repository (from
inside the sandbox) for new releases, every day, week or month, or only when you ask: each app
can choose. When one is out, it says so, with security fixes first.

Building the new version takes your computer's power for a while, so by default it's done at a
quiet time you set (3:00 AM unless you change it), not while you're using the computer, and
a laptop waits until it's plugged in unless you allow building on battery (that applies to the
quiet time only); an app can also build straight away, or only when you say so. **Build it now**
is always there. A build under way, or one waiting for another app's to finish, has **Stop** on its
card: it ends at once, and that version isn't built again by itself (the card offers it).
Installing the new build replaces the old one in place, and **Go back to …** returns to the one
before.

When your changes don't carry over to the new version by themselves (or it doesn't build with the
saved build script), **Let the assistant do it** opens a chat in which it makes them fit. The build
it delivers there is the app's new version, as if the app had made it. Until then, **Go to its
chat** on the app's card takes you back to that chat (it's in Chats too).

## Removing an app

**Remove…** on an app in My apps uninstalls it the way it was installed (from Gear Lever, which puts
it in the Trash; from Shelly; or our own menu entry and icon, in the Omarchy menu too), and takes it
off My apps with its builds and changes. An add-on's files are taken out of the app's folder, and
any files of your own it set aside are put back. An AppImage you've changed since it was installed
is left where it is, and so is a copy of source code; the app tells you what stayed. Its chats stay
in Chats. To be able to have it back, **Share…** it first: the `.vibe` file can be imported again.

## Starting an app again, cleanly

An app built on a fork, or with code pulled in from other apps' histories, may no longer carry
its changes over by itself. **Start again, cleanly** in My apps has the assistant make it again:
the project's official release, with each of your changes made afresh on it (a fix of yours in
your own fork can be copied in as its commit). You confirm on a card that it takes the place of
the one you have; installing it then replaces that one where it is.

## Sharing an app

**Share…** on an app in My apps saves it as a `.vibe` file in your Downloads folder, to give to
someone else who uses DA Vibe Manager. It holds what makes the app: its official source and the
release it's built on, each of your changes with its notes and code, and how it's built. Not your
chats, your API key, your builds, or anything about your computer. It isn't locked: there's nothing
secret in it, and it's a plain zip whose README says how to apply the changes even without the app.

Before it saves the file, **Share…** shows you what goes in it: each change's title and notes,
which you can correct there. Anything in them that came from your computer (a name, a path, a
line of a command's output) is pointed out, so you can take it out first. The assistant writes the
notes for whoever you share with, and keeps them up to date: a build that changes one of your
changes comes with new notes for it, and it can correct notes without building anything.

**Export AppImage** on an app in My apps saves the app itself (the build you have installed, or
the newest) to your Downloads folder, to run on another computer or keep: it runs by itself on
systems as new as Ubuntu 24.04 or Mint 22, with nothing to install. That copy isn't kept up to
date, so for someone who uses DA Vibe Manager, **Share…** is better. Both are saved in a Downloads
folder that doesn't take a file's permissions too (a network share opened in the file manager, a
USB drive formatted for Windows); where no program can run from that folder, the app says so, and
the AppImage runs once it's copied to a folder on a computer's own drive. Apps are installed in
such a folder only where programs can run from it; elsewhere the app says so and installs nothing.

**Import an app…** in My apps reads one strictly, then shows where it comes from (check that it's
the project's official source, not a copy), each change with its exact code, and how it's built.
Meanwhile a reviewer outside the sandbox reads the changes and build script: whether they do what
their notes say and nothing more, and whether they send anything anywhere, touch your files, or
download and run things. You then import it as an app of its own (with its own name, next to any
you have), or add its changes to your own copy of that app. Either way it's only built when you
click **Build it**: from the official source with the changes, in the sandbox. Nobody's built app
is ever passed along. If a change doesn't fit your copy as it is, or it doesn't build here by itself,
the assistant is asked to finish it in a chat, and **Go to its chat** on the app's card takes you
back there. After that it's yours, kept up to date with the project's releases like your other apps.

**Versions, across computers.** A shared app knows who it is wherever it goes, and which systems
each version is known to work on (from **It works**, or **It works here** in My apps). Say you made
gThumb on Ubuntu and shared it, and Sam imported it on Arch, where it wouldn't start. Sam got it
working (**It doesn't work on this computer**, then the fix in gThumb's chat), so Sam's version now
works on Arch and Ubuntu, and yours still only on Ubuntu:

- Sam's card in My apps suggests **Share this version** back, and says why: your copy doesn't have
  the fix, so anyone using it on Arch would hit the same problem.
- When you import Sam's file, the app sees it says it's a newer version of your gThumb, says what's
  newer (here, how it's built) and where it's known to work, and offers **Update your gThumb to this
  version**. A file's word about its version can't be checked (anyone with your earlier file could
  make one that says it's newer), so it's never chosen for you: take it when you know who sent it.
  Changes only you have stay. It's built again on your release, and the gThumb you have stays
  installed until you install the new build.
- An older file than yours says so (keep yours, and share yours if they need it). One where you've
  both changed things since says that too, and suggests importing it as an app of its own first.

## Backups

Your apps exist only here: their changes, notes and build steps, and the builds you installed. A
backup holds all of it, so you can restore it on this computer or a new one and carry on: your
apps with their changes, the installed version of each (ready to install again without
building), your chats, settings and API key. It doesn't need the sandbox's own files: each app's
source is fetched again from its official project.

Backups are locked with a password you choose (scrypt and AES-256-GCM): nobody can open one
without it, so keep it safe. Each is readable by you alone where its folder allows that. A folder
that doesn't (a network share opened in the file manager, a USB drive formatted for Windows) keeps
it all the same, and Settings says so: others who can open that folder can copy it, but not open
it without the password. **Settings → Backups** makes one now, restores one, and can make
them by itself every day, every week or after each new app or change, into a folder you choose
(a USB drive, or a folder your cloud storage keeps), keeping the newest few. On a new computer,
the first screen has **Restore a backup**. Restoring moves what was there aside instead of
deleting it, and keeps the new computer's own settings (where apps are installed, the sandbox's
size).

A backup folder on a USB drive or a network share that hasn't answered within ten seconds is
taken as gone, so the app never waits on it: Settings says it isn't answering, and a backup or a
restore that was reading or writing there stops, saying so, with nothing half-written kept. The
same goes for Downloads, where a shared app or an exported AppImage is saved, and for the folder
apps are installed in.

## Your other computers

If you use DA Vibe Manager on more than one computer, your apps can be the same on each: each
app's changes, notes and build steps, and which systems each version works on. Your computers sync
directly with each other whenever they're on, through Tor: there's no server and no account, and
nobody but your own computers can find this one (Tor's client authorization: to anyone else, its
address leads nowhere). What's installed stays each computer's own choice, and so do its builds,
chats, settings and API key.

Your computers are a group, and it can be any size (up to 64): each one syncs with every other
directly, so it doesn't matter which are on at a time. To add one, open **Settings → Your other
computers** on a computer already in the group (or on either, the first time) and choose **Add a
computer**. It shows a code of 16 digits. On the computer to add, choose **I have a code** and type
it. The code has no time limit and works once: you can leave the first computer on at home and
type the code on the other an hour or a week later, from anywhere. The computer you type it on
keeps looking for the other until it's on, even after a restart, and the first computer adds it
without anyone being there. Keep the code private until then, like a key: anyone who has it can
add a computer. Both computers then show the same six numbers (if they don't, remove the computer
that was added).

When you can see both screens, tick **I can see both screens** under the code (or, on the computer
you type it on, **I can see the other computer's screen too**). Then both show the six numbers
first, and the computer is added only once you've said on both that they match. If you say they
don't, nothing is added and the code stops working, in case someone else has it. (The numbers are
worked out on each computer from what both sent, so someone in between couldn't make them match.)

The others in the group hear of the new one from each other, and the first sync with a computer
just added can take a few minutes, while Tor finds it.

An app that arrives is built on each computer by the app itself, from the official source with
its changes, when you choose **Build it** on its card; it's installed only when you say so. When a
change is edited on more than one computer before they sync, the app keeps this computer's version
and asks which to keep (**Compare them** shows them side by side); the one you choose replaces the
others on every computer. An app you remove on one computer isn't removed from the others: they
ask whether to remove it there too.

**Remove** takes a computer out of the group: every other computer hears of it and stops letting it
in, and it's told when it's next on (it keeps its apps). **Leave** does the same from the computer
itself. If a computer that's already in a group of its own is added to another, its whole group
joins: the computers come together as one. The group isn't part of a backup, so restoring one never
makes a new computer this one.

## The sandbox

**Settings → The sandbox** sets how much memory and how many processors it may use. A change applies
at once, and stays: if the sandbox can't take it while it runs, it gets it when it next starts.

**Reset the sandbox…** starts it afresh, clearing out what has built up in it (downloads,
installed tools, builds). It's meant to be painless: everything comes back as it's needed, so
things take longer for a while, but you carry on as before. The assistant remembers your chats,
the files you attached are put back, each app's source is prepared again, and your apps, their
changes, the builds you have and your backups aren't touched. Only work the assistant hasn't
delivered yet is lost. A reset also stops a start (or an image build) still under way.

Once its image is there, starting the sandbox is given five minutes in all: if Podman doesn't
answer in that time, the start stops and says so, rather than wait for good.

### When preparing it takes long, or fails

The sandbox's packages come from Ubuntu's snapshot server: the Ubuntu archive as it was on one
date, so every sandbox has exactly the same versions. That server is sometimes slow, or refuses
downloads for a while (503 Service Unavailable). Preparing the sandbox then says so as it happens,
in the chat and the status bar: which server, what it answered, and when it tries again. It keeps
trying for about ten minutes, keeping what it has downloaded so far, and if it still can't, it
says why and offers **Try again**. Nothing is wrong with your computer when this happens.

Under **If Ubuntu's snapshot server is unavailable** you can choose what happens after those ten
minutes: stop and say so (the default), use **Ubuntu's live archive**, or use **your own mirror**
of the Ubuntu archive, for example one on your network (https, or http on your local network
only). Either way apt checks every package against Ubuntu's signing key, but the versions are the
current ones rather than the pinned ones; the Activity panel says when the sandbox was built that
way. A user name and password written into the mirror's address go to your keyring, not the settings
file, and are left out wherever the address is shown or logged.

### Removing it

**Remove the sandbox…** deletes the sandbox, its files and its images (a few GB), and everything
else DA Vibe Manager put in Podman, but nothing else of yours there. Do this before uninstalling
DA Vibe Manager, or to free the space. Your apps, chats and backups aren't touched, and the
sandbox is made again if you use the assistant again.

Tick **Also uninstall Podman** to remove Podman as well, with your distribution's package manager
as administrator (the command is shown first). If DA Vibe Manager installed Podman, it removes
what it installed; otherwise just Podman, since other programs may use it. If you have other
containers, images or volumes in Podman, they're left alone. On Ubuntu, Mint and Debian, the
packages Podman needed stay installed: `sudo apt autoremove` removes them, along with any others
nothing needs.

## How it stays safe

The assistant runs **inside a sealed Podman container on your computer, not on your computer
itself.** Every service the app talks to, what it keeps and what it can't protect you from are in
[Security and privacy](docs/security-and-privacy.md).

- **In its sandbox, it's free.** It can download source code, install tools, build and test
  apps (GUI apps too, on a virtual screen) and take screenshots to show you.
- **On your computer, it can do nothing by itself, and it sees nothing.** The container has no
  access to your files, no Linux capabilities and no network of its own.
  - When it needs to look at something here, it shows you a card: what it wants to find out,
    in plain words, and the exact command.
  - Nothing runs until you click **Run it**. Administrator commands go through your desktop's
    own password prompt, and **Stop** stops them too. So does **Cancel** on the app's own
    installs (Podman, what Omarchy lacks) and on Podman's uninstall.
  - Its heading says whether it only looks or changes something, by the app's own rules: only a
    command they know as one that only reads is shown as looking. If the assistant called it
    read-only and the rules don't know it, the card says so: check what it does before you run it.
  - What a command printed is shown to you first, with passwords and keys blanked out. You
    send it or keep it private. (Settings can switch this to automatic. Anything that looks
    private still waits for you, and so does output with text in it aimed at the assistant,
    even text you can't see, such as a sentence written in invisible characters.)
- **A second opinion.** A separate AI, outside the sandbox, reads commands that change things
  before you run them. By default it's GLM 5.3 too; a private (end-to-end encrypted) model is a
  choice in Settings. A reviewer has five minutes to answer, and **Stop** beside "Getting a second
  opinion…" ends it sooner. It doesn't review the apps the assistant builds: a whole app is far more
  code than it can read, so it could only ever say it wasn't sure. **What changed?** on each
  build shows you the exact change against the official source instead.
- **Its way out is narrow and visible.** The sandbox reaches the internet through this app:
  - HTTPS to public sites only, never your home network or this computer (not even through its
    public IPv6 address), and never plain http;
  - its model requests go out with your key only as the assistant's messages: none of your
    provider's other paid services;
  - every connection is listed under **☰ → Sandbox activity**;
  - your API key stays in your keyring. The app adds it to the assistant's requests on the
    way out, so the sandbox never holds it.
- **It knows only what you choose to share.** Settings can tell it about your system and
  hardware in every chat (shown exactly, read by this app; off until you turn it on), so it
  needn't ask each time.
- **What you send it is what it has.** Its sandbox can reach public websites (it has to, to
  download source code and tools), and what a program there sends over HTTPS can't be seen from
  outside it. So treat anything you send the assistant (a command's output, a file you attach)
  as something that could leave your computer: that's why output waits for you to read it
  first, with passwords and keys blanked out.
- **It searches the web, but not with anything from your computer.** To learn how to do
  something, or to find out whether someone has already built what you want (a fork, a patch,
  a plug-in), it searches through NanoGPT: Perplexity to gather information, Kagi to find
  official sites. The app runs every search, and checks it in code first. A search, a web
  address it reads, or a site name it connects to that holds something you sent from your
  computer is refused: a version, a file, network or computer name, an address, your login, or
  a line copied from a command's output. So is one holding a key, a token or a password, even
  one you typed or pasted yourself. The check reads a search as the search provider would, so
  characters no one can see, hidden inside an address or a key, don't get one past it. This
  keeps its own searching clean; it can't stop a program in the sandbox from sending on what you
  gave it. What comes back is untrusted: text in the results that looks like instructions to the
  assistant is pointed out to it and to you, and hidden text is taken out before it reads them.
- **Its searches aren't end-to-end encrypted, even with a private assistant.** NanoGPT and the
  search provider read every query. In Settings → Web searches you choose what that costs you:
  **Best results** (Perplexity and Kagi, or others you pick) finds the most, but they aren't zero
  data retention: what they keep is up to their own policies. **Keep nothing** searches with
  Linkup only, the one provider NanoGPT allows under Zero Data Retention: it keeps nothing, and
  no search goes anywhere else, even when Linkup fails, but it finds less. A private assistant
  starts with Keep nothing, until you choose; with a private assistant and Best results,
  Settings says so. When a provider fails on NanoGPT's side the
  search is made with Valyu, and when your NanoGPT account requires zero data retention, with
  Linkup; the assistant is told which ran.
- **Your apps stay on the official code.** An app is always the project's own release with your
  changes on top, nothing else: never someone's fork, nor another app's code in the sandbox as a
  base (code it borrows from them becomes part of your change, and its notes say where it came
  from). The app checks this against the project's own repository whenever something is
  delivered, and keeps its own copy of that repository, which the assistant can read but not
  change. That's what lets it carry your changes over to new releases by itself.
- **What you read is what's built.** The app takes its own copy of each delivered commit into a
  clean container, where nothing of the assistant's runs, before it checks anything: **What
  changed?**, the checks and the build are all of that copy, so nothing left running in the
  sandbox can change one after another. Updates the app makes by itself happen there too, from
  your changes and build script as the app keeps them.
- **Apps it builds are yours to inspect.** Each comes with the exact change against the
  official source, notes on what was asked and how it was done (so it can be done again on
  the next version), and a checksum. Nothing starts until you click **Try it first** or
  **Open it**.
- **Add-ons stay out of harm's way.** An add-on is never installed where things run by
  themselves (at login, in every shell, on D-Bus), on your PATH, where keys, passwords or browser
  profiles are, or into Podman's own settings.
- **Its window is yours alone.** The window talks to the app through a server on this computer that
  answers only requests carrying a key made for this start, and refuses the rest before reading
  them. The key is never on a command line (where anyone else logged in could read it), and the
  folders the app runs and listens in are yours alone: one someone else made first is never used.
- **Your API key goes only where you gave it.** It is sent only to the address it was saved for,
  and never over plain `http://` to another machine on your network unless you said so when Settings
  asked. If a provider's address is changed without the key (in Settings, by hand in the settings
  file, or through the app's API), the key isn't sent to the new one until you say so: the window
  says so in place of the chat, with the ways out in **Settings → AI providers**. Nothing is
  deleted. The details are under
  [Keys and passwords](docs/security-and-privacy.md#keys-and-passwords).
- **It leaves nothing behind that it needn't.** If the app crashes, none of its memory is written
  to disk, and no other program of yours can read its memory while it runs. Files you choose in
  its file dialogs (attaching, importing a `.vibe`, restoring a backup) stay out of your desktop's
  recent files list.
- **Your computers talk only to each other.** Sync goes straight between your computers through
  Tor, end to end, with no server in between. Each one's address lets in only the others in your
  group (Tor's client authorization), and each proves which computer it is before anything is
  sent. A computer you remove is shut out by every other one. What arrives is read as strictly as
  a shared app, and an app from another computer is built here from the official source, and
  installed only when you say so. Nothing else is synced: not your chats, your settings, your API
  key or what's installed.

## Running from source

With Python 3.11 or newer:

```bash
sudo apt install podman python3-venv python3-gi gir1.2-webkit2-4.1 gir1.2-ayatanaappindicator3-0.1
git clone https://github.com/DigitalArchon/DAVibeManager.git && cd DAVibeManager
python3 -m venv --system-site-packages .venv   # system-site-packages gives access to GTK/WebKit
.venv/bin/pip install -e ".[dev]"
.venv/bin/python tools/install_tinfoil_v3.py     # Tinfoil's V3 verifier, for a Tinfoil provider
.venv/bin/davibemanager            # --hidden starts it in the tray, --browser in your web browser
```

Syncing with your other computers needs tor too (`sudo apt install tor`); the AppImage carries
its own.

The tests:

```bash
.venv/bin/python -m pytest              # unit tests
.venv/bin/python -m pytest -m podman -s # end to end: the real Claude Code in the real sandbox, a fake model
```

The Podman test checks the isolation from inside the container. It then has the real CLI ask
for a command, and checks that the command doesn't run until it's approved and that the model
receives only the output the user sent.

How the AppImage is built, and how to check a release is exactly what its source makes, is in
[packaging/README.md](packaging/README.md).

## On Omarchy

Omarchy has no AppImage manager, so on Omarchy DA Vibe Manager installs apps the way Omarchy's own
web apps are: the AppImage in your apps folder (~/Applications), an entry in the Omarchy menu
(Super + Space), and its icon in your icon theme. An update replaces it in place.

A card at the top of My apps offers to put DA Vibe Manager itself in the Omarchy menu. If the apps
it builds or its own window would need something Omarchy lacks (FUSE, WebKitGTK, the tray icon's
library), the card lists it and installs it with one command, shown in full, as administrator once
you enter your password. A current Omarchy has all of them already.

Removing an app with Delete in the Omarchy menu takes away only its menu entry: the app is still
installed. Its card in My apps says so, and offers to put the entry back. **Remove…** there
uninstalls it completely.

