"""Friendly terminal chat shared by start.py and run_client.py.

Design goals: nothing to memorise. Paste a friend's card and it just works, the chat is selected
automatically, and every error is a plain sentence."""
import asyncio, getpass, os, sys, threading

from .crypto import CryptoError, DecryptError, parse_channel_code
from .node import Node, parse_trackers, friendly, MAX_TRACKERS

HELP = """What you can do:
  just type            send a message to the current chat (or a post, if it is your channel)
  paste a card         (a long text starting with shade1:)  adds that friend
  /card                show YOUR card - send it to a friend (any messenger, mail, paper)
  /profile <name> [| <bio>]   set your profile - everyone you talk to sees it
  /list                your friends, groups and channels
  /to <name>           choose who you are chatting with
  /file <path>         send a file to the current friend
  /get <number> [dir]  download a file you received (default folder: downloads)
  /group new <name> <friend> <friend> ...     /group add <friend>   /group rm <friend>   /group leave
  /invites             show group invitations waiting for your answer
  /accept <number> | /decline <number>        answer an invitation (/invites lists them)
  /channel new <id|-> <name> [<desc>]   /channel join <code|id>    /channel info <id>
  /channel post <text>                 /channel sync              /channel leave <id>
  /channel file <path>                 owner only: post a file into your channel
  /channel code [<id>]                 show a channel code (owner only)
  /safety              safety number - compare it with your friend by voice or in person
  /verify  /block      mark the current friend as verified / block them
  /rotate              make a new card (old cards stop being the main way in)
  /trackers            list your trackers (up to 100 are used together)
  /tracker add <code> [<code> ...]     /tracker rm <code>
  /quit                leave (Ctrl+C works too)"""

WELCOME = """Quick start:
  1. Send YOUR card (below) to a friend.
  2. Paste THEIR card here and press Enter.
  3. Type a message. That's it.   (/help shows everything)"""


def ask_password(path):
    """Password from SHADE_PASSWORD (or NEXUS_PASSWORD from older builds), or typed. New state file => asked twice."""
    env = os.environ.get("SHADE_PASSWORD", os.environ.get("NEXUS_PASSWORD"))
    if env is not None: return env
    if not os.path.exists(path):
        print("First start: choose a password. It locks your messages and keys on this computer.")
        print("There is NO way to recover it, so don't forget it.")
        while True:
            a = getpass.getpass("New password: ")
            if a and a == getpass.getpass("Repeat it: "): return a
            print("Empty or not the same, try again.")
    return getpass.getpass("Password: ")


def open_node(path, tracker, **kw):
    """Open (or create) the encrypted state; 3 tries on a wrong password."""
    for attempt in range(3):
        pw = ask_password(path)
        try: return Node.open(path, pw, tracker, **kw)
        except DecryptError:
            print("Wrong password." + (" Try again." if attempt < 2 else ""))
            if env is not None: break
    sys.exit("Could not unlock your data. Is it the right file?")


def _stdin_lines(loop, q):
    """Read stdin in a daemon thread so quitting never hangs on a blocked read."""
    def run():
        try:
            for line in sys.stdin: loop.call_soon_threadsafe(q.put_nowait, line)
        finally: loop.call_soon_threadsafe(q.put_nowait, None)
    threading.Thread(target=run, daemon=True).start()


async def chat(n: Node, interval: float = 2.0):
    await n.start()
    q: asyncio.Queue = asyncio.Queue(); _stdin_lines(asyncio.get_running_loop(), q)
    cur, files = [None], []          # cur = [(id, "c"|"g")]

    def name(i): return n.display_name(i)
    def gname(i): return n.groups[i]["name"] if i in n.groups else i[:8]
    def label(c): return name(c[0]) if c[1] == "c" else ("#" + n.channels[c[0]].get("n", c[0]) if c[1] == "ch" else gname(c[0]))
    def pick(c): cur[0] = c; print(f"-> now chatting with {label(c)}")

    invites_order = []                  # handles for /accept <number>

    def show_invites():
        invites_order.clear(); invites_order.extend(n.group_invites)
        if not invites_order: print("No invitations waiting."); return
        for k, (gid, inv) in enumerate(invites_order.items(), 1):
            print(f"  {k}. '{inv['name']}' by {name(inv['admin'])}  (accept: /accept {k}, decline: /decline {k})")

    async def line(prompt=None):
        if prompt: print(prompt, end="", flush=True)
        l = await q.get()
        return None if l is None else l.strip()

    def show(e):
        k = e["kind"]
        if k == "msg": return f"[{name(e['from'])}] {e['text']}"
        if k == "group_msg": return f"[{gname(e['gid'])}] {name(e['from'])}: {e['text']}"
        if k == "chan_msg": return f"[#" + (n.channels.get(e['conv'][3:], {}).get('n') or e['conv'][3:]) + "] " + e["text"]
        if k == "file":
            files.append(e["manifest"]); return f"[{name(e['from'])}] sent a file '{e['text']}'  ->  /get {len(files)}"
        if k == "chan_file":
            files.append(e["manifest"])
            cap = f"  ({e['text']})" if e["text"] else ""
            return "[#" + (n.channels.get(e['conv'][3:], {}).get('n') or e['conv'][3:]) + "] posted a file " + \
                   f"'{e['manifest']['name']}'{cap}  ->  /get {len(files)}"
        if k == "group_request": return f"* {name(e['from'])} invited you to '{e['text']}' - /invites to answer"
        if k == "group_member_ok": return f"* {name(e['from'])} approved and joined '{e['text']}'"
        if k == "group_declined": return f"* {name(e['from'])} declined '{e['text']}'"
        if k == "group_joining": return f"* approval sent for '{e['text']}' - waiting for the admin"
        if k == "group_joined": return f"* you joined '{e['text']}'"
        if k == "group_created": return f"* group '{e['text']}' created - waiting for approvals"
        return f"* {e['text']} ({name(e['from'])})"

    async def poller():
        warned = False
        while True:
            try:
                for e in await n.poll():
                    print(show(e))
                    if cur[0] is None and e.get("from") in n.contacts and e["kind"] == "msg": pick((e["from"], "c"))
                warned = False
            except Exception as ex:
                if not warned: print("(" + friendly(ex)[1] + " Retrying...)"); warned = True
            await asyncio.sleep(interval)

    def resolve(key):
        i = n.find(key)
        if i: return i, "c"
        g = [g for g, v in n.groups.items() if g.startswith(key) or v["name"] == key]
        if len(g) == 1: return g[0], "g"
        ch = [h for h in n.channels if h == key.lower() or h.startswith(key.lower())]
        return (ch[0], "ch") if len(ch) == 1 else None

    async def add_card(card, nm=None):
        known = set(n.contacts)
        pid = n.add_contact(card, nm)
        if not n.contacts[pid].get("name"):
            ans = await line("Name for this friend: ")
            n.contacts[pid]["name"] = (ans or pid[:8]) ; n.save()
        print(("Updated " if pid in known else "Added ") + name(pid) + ".")
        pick((pid, "c"))

    print(WELCOME)
    print(f"\nYour card:\n{n.card()}\n")
    print("Connected: " + ("others can reach you directly." if n.advert else "using relays (that works too)."))
    if len(n.contacts) == 1: pick((next(iter(n.contacts)), "c"))
    task, upkeep = asyncio.create_task(poller()), asyncio.create_task(n.maintain())

    try:
        while True:
            text = await line()
            if text is None: break
            if not text: continue
            try:
                if text.startswith(("shade1c:", "nexus1c:")):
                    r = await n.join_channel(text.strip())
                    print(("Joined " if r.get("joined") else "Info: ") + r.get("h", "")); continue
                if text.startswith(("shade1:", "nexus1:")): await add_card(text); continue
                if not text.startswith("/"):
                    if not cur[0]: print("Nobody selected yet. Paste a friend's card, or /to <name>."); continue
                    if cur[0][1] == "c": await n.send(cur[0][0], text)
                    elif cur[0][1] == "g": await n.group_send(cur[0][0], text)
                    else: await n.post_channel(cur[0][0], text)
                    continue
                cmd, *arg = text[1:].split()
                if cmd in ("quit", "exit", "q"): break
                elif cmd in ("help", "h", "?"): print(HELP)
                elif cmd in ("card", "me"): print(n.card())
                elif cmd == "add":
                    if not arg: print("Paste the card after /add (or just paste the card alone)."); continue
                    await add_card(arg[0], arg[1] if len(arg) > 1 else None)
                elif cmd in ("list", "contacts", "ls"):
                    if not n.contacts and not n.groups and not n.channels: print("No friends yet. Paste a friend's card to add one.")
                    for i, c in n.contacts.items():
                        pf = (c.get("pfp") or {}).get("n")
                        print(f"  {name(i):14} {'verified ' if c.get('verified') else ''}{'blocked ' if c.get('blocked') else ''}{'(message request)' if c.get('stub') else ''}{'· profile: ' + pf if pf else ''}")
                    for g, v in n.groups.items():
                        pend = (", " + str(len(v.get("pending", {}))) + " pending") if v.get("pending") else ""
                        st = " (joining…)" if v.get("state") == "joining" else ""
                        print(f"  group {v['name']}{st}: {', '.join(name(m) if m != n.id else 'me' for m in v['members'])}{pend}")
                    for h2, ch in n.channels.items():
                        print(f"  channel #{h2} '{ch.get('n')}'{' (owner)' if ch.get('mine') else ''}")
                elif cmd == "profile":
                    if not arg: 
                        p = n.profile
                        print("No profile yet. /profile <name> [| <bio>]" if not p else f"name: {p.get('n')}\nbio: {p.get('s')}")
                    else:
                        line_text = text[len("/profile"):].strip(); nm, _, bio = line_text.partition("|")
                        p = n.set_profile(nm.strip(), bio.strip()); await n.push_profile()
                        print(f"Profile saved ({p['n']}) - it goes to everyone with your next messages.")
                elif cmd == "invites": show_invites()
                elif cmd in ("accept", "decline"):
                    try: k2 = int(arg[0]) - 1
                    except (IndexError, ValueError): print(f"Usage: /{cmd} <number> (see /invites)"); continue
                    if not 0 <= k2 < len(invites_order): print("No such invitation number. /invites lists them."); continue
                    gid = list(invites_order)[k2]
                    if cmd == "accept":
                        await n.accept_invite(gid); print("Approved - you are in as soon as the admin confirms."); pick((gid, "g"))
                    else:
                        await n.decline_invite(gid); print("Declined.")
                elif cmd in ("to", "chat"):
                    c = resolve(arg[0]) if arg else None
                    pick(c) if c else print("Not found. /list shows your friends.")
                elif cmd == "safety":
                    if not cur[0] or cur[0][1] != "c": print("Choose a friend first: /to <name>"); continue
                    print(f"Safety number with {name(cur[0][0])}:\n  {n.safety_number(cur[0][0])}\nIf your friend sees the same number, nobody is in the middle.")
                elif cmd == "verify" and cur[0]: n.verify(cur[0][0]); print("Marked as verified.")
                elif cmd == "block" and cur[0]: n.block(cur[0][0]); print("Blocked.")
                elif cmd == "rotate": n.rotate_intro(); print("New card:\n" + n.card())
                elif cmd in ("trackers", "tracker"):
                    if arg and arg[0] in ("add", "rm"):
                        good, bad = parse_trackers(" ".join(arg[1:]))
                        if bad or not good: print("That code doesn't look right (host:port#64-hex-key)."); continue
                        if arg[0] == "add":
                            res = [n.add_tracker(t) for t in good]; print(f"Added {res.count('added')}, already there {res.count('duplicate')}.")
                            await n.resync_trackers()
                        else: print("Removed." if n.remove_tracker(good[0]) else "Not in your list.")
                    for t in n.tracker_info():
                        print(f"  {'up  ' if t['ok'] else 'down'} {t['host']}:{t['port']}  {'list only' if t['store'] is False else 'mail+list'}{'  (default)' if t['default'] else ''}")
                    print(f"  {len(n.trackers)}/{MAX_TRACKERS} trackers")
                elif cmd == "group":
                    sub = arg[0] if arg else ""
                    if sub == "new":
                        ids = [n.find(x) for x in arg[2:]]
                        if len(arg) < 3 or None in ids: print("Usage: /group new <name> <friend> <friend> ..."); continue
                        cur[0] = (await n.create_group(arg[1], ids), "g")
                        print("Group created. Approval requests were sent - members join as they approve.")
                    elif sub == "add" and cur[0] and n.find(arg[1]): await n.add_member(cur[0][0], n.find(arg[1])); print("Approval request sent.")
                    elif sub == "rm" and cur[0] and n.find(arg[1]): await n.remove_member(cur[0][0], n.find(arg[1])); print("Removed.")
                    elif sub == "pending" and cur[0]:
                        pend = n.groups[cur[0][0]].get("pending", {})
                        print("Waiting for: " + ", ".join(name(m) for m in pend) if pend else "Nobody is pending.")
                    elif sub == "leave" and cur[0]: await n.leave_group(cur[0][0]); cur[0] = None; print("Left the group.")
                    else: print("Usage: /group new <name> <friend>... | add <friend> | rm <friend> | pending | leave")
                elif cmd == "channel":
                    sub = arg[0] if arg else ""
                    if sub == "new":
                        if len(arg) < 3: print("Usage: /channel new <id|-> <name> [description]  (- = private, random id, share only the code)"); continue
                        try:
                            hid = "" if arg[1] == "-" else arg[1].lower()      # '-': private channel, nobody needs its id
                            code = await n.create_channel(hid, arg[2], " ".join(arg[3:]))
                        except CryptoError as e:
                            print(e); continue
                        print(f"Channel #{parse_channel_code(code)['h']} created.\nYour channel code (share it so people can read):\n  {code}")
                    elif sub == "join" and len(arg) > 1:
                        r = await n.join_channel(" ".join(arg[1:]))
                        print(("Joined " if r.get("joined") else "Found ") + "#" + r.get("h", "") + (" - you need the channel code to read it." if r.get("info") else ""))
                        if r.get("joined"): pick((r["h"], "ch"))
                    elif sub == "info" and len(arg) > 1:
                        m = await n.find_channel(arg[1])
                        print(f"#{m['h']}: {m['n']}" + (f" - {m['d']}" if m.get("d") else "") if m else "Not found on your trackers.")
                    elif sub == "post":
                        if not cur[0] or cur[0][1] != "ch": print("Choose your channel first: /to <id>"); continue
                        await n.post_channel(cur[0][0], text[len("/channel post"):].strip()); print("Posted.")
                    elif sub == "file":
                        if not cur[0] or cur[0][1] != "ch": print("Choose your channel first: /to <id>"); continue
                        path = " ".join(arg).strip("'\"")
                        if not os.path.isfile(path): print("File not found:", path); continue
                        await n.post_channel_file(cur[0][0], path); print("File posted - followers get it on their next sync.")
                    elif sub == "sync":
                        got = await n.sync_channels(force=True)
                        print("New posts: " + (", ".join(f"#{g['h']}: {g['n']}" for g in got) if got else "none"))
                    elif sub == "leave" and len(arg) > 1:
                        n.leave_channel(arg[1].lower()); print("Left the channel.")
                    elif sub == "code":
                        h2 = arg[1].lower() if len(arg) > 1 else (cur[0][0] if cur[0] and cur[0][1] == "ch" else None)
                        if not h2 or h2 not in n.channels or not n.channels[h2].get("code"): print("Only the channel owner has its code."); continue
                        print(n.channels[h2]["code"])
                    else: print("Usage: /channel new|join|info|post|file|sync|leave|code")
                elif cmd == "file":
                    if not cur[0]: print("Choose a friend first: /to <name>"); continue
                    path = " ".join(arg).strip('"\'')
                    if not os.path.isfile(path): print("File not found:", path); continue
                    await n.send_file(cur[0][0], path); print("File sent.")
                elif cmd == "get":
                    k = int(arg[0]) - 1
                    if not 0 <= k < len(files): print("No such file number."); continue
                    print("Saved to", await n.fetch_file(files[k], arg[1] if len(arg) > 1 else "downloads"))
                else: print("Unknown command. /help shows what you can do.")
            except CryptoError as ex: print("Problem:", ex)
            except ConnectionError: print("Could not reach the server right now. Check the connection and try again.")
            except (KeyError, IndexError, TypeError, ValueError): print("That didn't work - check the command (/help).")
            except OSError as ex: print("File problem:", ex)
    finally:
        task.cancel(); upkeep.cancel(); await n.stop()
        print("Bye.")
