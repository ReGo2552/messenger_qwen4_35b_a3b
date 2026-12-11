"use strict";

// p2pchat local web UI.
//
// XSS rule from the spec: every user-controlled string (message bodies,
// aliases, invite text, error messages) is rendered exclusively via
// textContent / createElement. There is no innerHTML, no insertAdjacentHTML
// and no eval anywhere in this file.

const $ = (id) => document.getElementById(id);

// Typing indicator timing. Outgoing signals are throttled (the peer only
// needs a few per burst), the incoming "печатает" hint expires after a few
// seconds so a lost signal cannot stick forever.
const TYPING_SEND_MIN_INTERVAL = 2500;
const TYPING_SHOW_MS = 4000;

const state = {
  token: "",
  peerId: "",
  contacts: [],
  activePeer: "",
  // Group chat state (mutually exclusive with activePeer).
  groups: [],
  activeGroup: "",     // group id of the open group chat, "" when none
  activeGroupName: "",
  groupEpoch: 0,
  groupMemberCount: 0,
  seenGroupMsgIds: new Set(),
  ws: null,
  wsRetry: 0,
  wsTimer: 0,
  seenMsgIds: new Set(), // wire msg ids already rendered in the open chat
  historyLoading: false,
  historyDirty: false,
  typingUntil: 0,    // while Date.now() < typingUntil the active peer is typing
  lastTypingSent: 0, // ms timestamp of the last outgoing typing signal
  typingTimer: 0,
};

// --- tiny DOM helpers --------------------------------------------------------

function el(tag, cls, text) {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text !== undefined && text !== null) n.textContent = String(text);
  return n;
}

function show(id) { $(id).hidden = false; }
function hide(id) { $(id).hidden = true; }

function shortPeer(id) {
  if (typeof id !== "string" || id.length <= 16) return id;
  return id.slice(0, 8) + "..." + id.slice(-4);
}

// --- API ------------------------------------------------------------------------

async function api(path, body, method) {
  const opts = {
    headers: { Authorization: "Bearer " + state.token },
    method: method || (body !== undefined ? "POST" : "GET"),
  };
  if (body !== undefined) {
    opts.headers["Content-Type"] = "application/json";
    opts.body = JSON.stringify(body);
  }
  let res;
  try {
    res = await fetch(path, opts);
  } catch (e) {
    throw new Error("Узел недоступен. Проверьте, что демон запущен.");
  }
  if (res.status === 401) {
    logout("Токен отклонён. Войдите заново.");
    throw new Error("unauthorized");
  }
  let data = null;
  try { data = await res.json(); } catch (e) { /* empty body */ }
  if (!res.ok) {
    throw new Error((data && data.error) || "Запрос не выполнен (HTTP " + res.status + ")");
  }
  return data;
}

// --- login / logout --------------------------------------------------------------

function showLogin(message) {
  disconnectWS();
  hide("app");
  show("login");
  $("token-input").value = "";
  if (message) {
    $("login-error").textContent = message;
    show("login-error");
  } else {
    hide("login-error");
  }
  $("token-input").focus();
}

function logout(message) {
  state.token = "";
  state.peerId = "";
  state.contacts = [];
  state.activePeer = "";
  state.groups = [];
  state.activeGroup = "";
  state.activeGroupName = "";
  sessionStorage.removeItem("p2pchat.token");
  showLogin(message || "");
}

$("login-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const tok = $("token-input").value.trim();
  if (!tok) return;
  state.token = tok;
  try {
    await enterApp();
    sessionStorage.setItem("p2pchat.token", tok);
  } catch (err) {
    // 401 is handled by api() via logout(), which shows its own message.
    if (err.message !== "unauthorized") {
      $("login-error").textContent = err.message;
      show("login-error");
    }
  }
});

async function boot() {
  state.token = sessionStorage.getItem("p2pchat.token") || "";
  if (!state.token) {
    showLogin("");
    return;
  }
  try {
    await enterApp();
  } catch (err) {
    if (err.message !== "unauthorized") {
      showLogin("Узел недоступен. " + err.message);
    }
  }
}

async function enterApp() {
  const me = await api("/api/v1/whoami");
  state.peerId = me.peer_id;
  hide("login");
  show("app");
  $("me-peer").textContent = state.peerId;
  $("me-peer").title = "Ваш PeerID: " + state.peerId;
  $("me-avatar").textContent = state.peerId.slice(0, 1);
  await refreshContacts();
  await refreshGroups();
  connectWS();
}

// --- contacts -----------------------------------------------------------------------

function contactByPeer(peer) {
  return state.contacts.find((c) => c.peer_id === peer) || null;
}

async function refreshContacts() {
  let data;
  try {
    data = await api("/api/v1/contacts");
    state.contacts = data.contacts || [];
    hide("contacts-error");
  } catch (err) {
    if (err.message !== "unauthorized") {
      $("contacts-error").textContent = err.message;
      show("contacts-error");
    }
    return;
  }
  renderContacts();
}

function renderContacts() {
  const list = $("contacts");
  list.replaceChildren();
  for (const c of state.contacts) {
    list.appendChild(contactItem(c));
  }
  if (state.contacts.length === 0) show("contacts-empty");
  else hide("contacts-empty");
}

function contactItem(c) {
  const li = el("li");
  const btn = el("button", "contact-item");
  btn.type = "button";
  btn.dataset.peer = c.peer_id;
  if (c.peer_id === state.activePeer) {
    btn.classList.add("active");
    btn.setAttribute("aria-current", "true");
  }

  const dot = el("span", "status-dot" + (c.online ? " online" : ""));
  dot.setAttribute("aria-hidden", "true");

  const avatar = el("span", "avatar");
  avatar.setAttribute("aria-hidden", "true");
  avatar.textContent = (c.alias || c.peer_id).slice(0, 1);

  const body = el("span", "contact-body");
  const nameRow = el("span", "contact-name");
  nameRow.appendChild(el("span", "name", c.alias || shortPeer(c.peer_id)));
  nameRow.appendChild(el("span", "sr-only", c.online ? ", в сети" : ", не в сети"));
  if (c.verified) nameRow.appendChild(verifiedBadge());
  body.appendChild(nameRow);
  body.appendChild(el("span", "contact-sub", shortPeer(c.peer_id)));

  btn.appendChild(dot);
  btn.appendChild(avatar);
  btn.appendChild(body);
  if (c.unread > 0) {
    const badge = el("span", "badge", c.unread);
    badge.setAttribute("aria-label", c.unread + " непрочитанных сообщений");
    btn.appendChild(badge);
  }

  btn.addEventListener("click", () => openChat(c.peer_id));
  li.appendChild(btn);
  return li;
}

function verifiedBadge() {
  const span = el("span", "verified-badge");
  const svgNS = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(svgNS, "svg");
  svg.setAttribute("width", "14");
  svg.setAttribute("height", "14");
  svg.setAttribute("viewBox", "0 0 16 16");
  svg.setAttribute("aria-hidden", "true");
  const path = document.createElementNS(svgNS, "path");
  path.setAttribute("fill", "currentColor");
  path.setAttribute("d", "M13.78 4.22a.75.75 0 0 1 0 1.06l-7.25 7.25a.75.75 0 0 1-1.06 0L2.22 9.28a.75.75 0 0 1 1.06-1.06l2.72 2.72 6.72-6.72a.75.75 0 0 1 1.06 0z");
  svg.appendChild(path);
  span.appendChild(svg);
  span.appendChild(el("span", "sr-only", ", сверен"));
  return span;
}

// --- chat ----------------------------------------------------------------------------

async function openChat(peer) {
  state.activePeer = peer;
  state.activeGroup = "";
  state.activeGroupName = "";
  state.seenMsgIds = new Set();
  state.historyDirty = false;
  state.typingUntil = 0;
  clearTimeout(state.typingTimer);
  document.body.dataset.view = "chat";
  renderContacts();
  renderGroups();
  $("btn-members").hidden = true;
  $("btn-safety").hidden = false;

  const c = contactByPeer(peer);
  const name = c && c.alias ? c.alias : shortPeer(peer);
  $("chat-name").textContent = name;
  $("chat-avatar").textContent = name.slice(0, 1);
  updateChatSub();
  hide("messages-error");
  hide("send-error");
  hide("chat-placeholder");
  show("chat-pane");

  await loadHistory(peer);
  markRead(peer);
}

function updateChatSub() {
  const c = contactByPeer(state.activePeer);
  const sub = $("chat-sub");
  const typing = state.typingUntil > Date.now();
  sub.classList.toggle("typing", typing);
  if (!c) {
    sub.textContent = state.activePeer;
    return;
  }
  const parts = [];
  if (typing) parts.push("печатает");
  else parts.push(c.online ? "в сети" : "не в сети");
  if (c.verified) parts.push("сверен");
  parts.push(c.peer_id);
  sub.textContent = parts.join(", ");
}

async function markRead(peer) {
  const c = contactByPeer(peer);
  if (c && c.unread > 0) {
    c.unread = 0;
    renderContacts();
  }
  try {
    await api("/api/v1/read", { peer });
  } catch (err) {
    // The unread counter is cosmetic; failures are not worth surfacing.
  }
}

async function loadHistory(peer) {
  const box = $("messages");
  state.historyLoading = true;
  state.historyDirty = false;
  box.replaceChildren();
  box.appendChild(el("div", "msg-loading", "Загрузка истории"));
  try {
    const data = await api("/api/v1/history?peer=" + encodeURIComponent(peer));
    if (peer !== state.activePeer) {
      state.historyLoading = false;
      return;
    }
    box.replaceChildren();
    state.seenMsgIds = new Set();
    for (const m of data.messages || []) {
      box.appendChild(messageEl(m));
      if (m.msg_id) state.seenMsgIds.add(m.msg_id);
    }
    updateMessagesEmpty();
    scrollMessages();
    hide("messages-error");
  } catch (err) {
    if (err.message !== "unauthorized") {
      box.replaceChildren();
      $("messages-error").textContent = err.message;
      show("messages-error");
    }
  }
  state.historyLoading = false;
  // A live message arrived while the history was in flight: reload once so
  // nothing is lost between the snapshot read and the live append.
  if (state.historyDirty && peer === state.activePeer) {
    await loadHistory(peer);
  }
}

function messageEl(m) {
  const wrap = el("div", "msg " + (m.from_me ? "from-me" : "from-them"));
  if (m.msg_id) wrap.dataset.msgId = m.msg_id;
  wrap.appendChild(el("div", "bubble", m.body));
  const meta = el("div", "meta");
  meta.appendChild(el("span", "time", formatTime(m.created_at)));
  if (m.from_me) {
    const delivered = m.status === "delivered" || m.status === "read";
    const read = m.status === "read";
    const st = el("span", "status", read ? "прочитано" : delivered ? "доставлено" : "ожидает");
    st.dataset.status = read ? "read" : delivered ? "delivered" : "pending";
    meta.appendChild(st);
  }
  wrap.appendChild(meta);
  return wrap;
}

function formatTime(iso) {
  if (!iso) return "";
  const d = new Date(iso);
  if (isNaN(d.getTime())) return "";
  return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
}

function scrollMessages() {
  const box = $("messages");
  box.scrollTop = box.scrollHeight;
}

function updateMessagesEmpty() {
  if ($("messages").children.length === 0) show("messages-empty");
  else hide("messages-empty");
}

// appendLive renders one live message (WS echo or send response) into the
// open chat, deduplicating by wire msg id. Returns silently for other
// conversations; unread counters are bumped separately.
function appendLive(peer, m) {
  if (peer !== state.activePeer) return;
  if (m.msg_id) {
    if (state.seenMsgIds.has(m.msg_id)) return;
    state.seenMsgIds.add(m.msg_id);
  }
  if (state.historyLoading) {
    state.historyDirty = true;
    return;
  }
  $("messages").appendChild(messageEl(m));
  updateMessagesEmpty();
  scrollMessages();
}

async function sendMessage() {
  const input = $("msg-input");
  const text = input.value.replace(/\s+$/, "");
  if (!text || (!state.activePeer && !state.activeGroup)) return;
  hide("send-error");
  input.value = "";
  autoResize();
  try {
    if (state.activeGroup) {
      const gres = await api("/api/v1/groups/" + encodeURIComponent(state.activeGroup) + "/messages",
        { body: text });
      // The WS echo of this send may already have been rendered; dedup by
      // msg id makes exactly one bubble appear either way.
      appendGroupLive({
        body: text,
        from_me: true,
        status: "pending",
        msg_id: gres.msg_id || "",
        created_at: new Date().toISOString(),
      });
      return;
    }
    const res = await api("/api/v1/messages", { to: state.activePeer, body: text });
    // The WS echo of this send may already have been rendered; dedup by
    // msg id makes exactly one bubble appear either way.
    appendLive(state.activePeer, {
      body: text,
      from_me: true,
      status: "pending",
      msg_id: res.msg_id || "",
      created_at: new Date().toISOString(),
    });
  } catch (err) {
    if (err.message === "unauthorized") return;
    input.value = text;
    autoResize();
    $("send-error").textContent = err.message;
    show("send-error");
  }
}

function autoResize() {
  const t = $("msg-input");
  t.style.height = "auto";
  t.style.height = Math.min(t.scrollHeight, 140) + "px";
}

$("composer").addEventListener("submit", (e) => {
  e.preventDefault();
  sendMessage();
});

$("msg-input").addEventListener("keydown", (e) => {
  if (e.key === "Enter" && !e.shiftKey) {
    e.preventDefault();
    sendMessage();
  }
});

$("msg-input").addEventListener("input", () => {
  autoResize();
  maybeSendTyping();
});

// maybeSendTyping emits a typing signal at most once per TYPING_SEND_MIN_INTERVAL
// while the composer holds text. The signal is fire-and-forget: the peer only
// needs periodic pings to show "печатает", failures are ignored.
function maybeSendTyping() {
  if (!state.activePeer || !$("msg-input").value) return;
  const now = Date.now();
  if (now - state.lastTypingSent < TYPING_SEND_MIN_INTERVAL) return;
  state.lastTypingSent = now;
  api("/api/v1/typing", { peer: state.activePeer }).catch(() => {});
}

$("btn-back").addEventListener("click", () => {
  state.activeGroup = "";
  state.activeGroupName = "";
  document.body.dataset.view = "list";
});

// --- WebSocket with backoff reconnect --------------------------------------------------

function connectWS() {
  if (state.ws) return;
  const proto = location.protocol === "https:" ? "wss:" : "ws:";
  const url = proto + "//" + location.host + "/api/v1/events?token=" + encodeURIComponent(state.token);
  let ws;
  try {
    ws = new WebSocket(url);
  } catch (e) {
    scheduleReconnect();
    return;
  }
  state.ws = ws;
  setConn("connecting");

  ws.onopen = () => {
    state.wsRetry = 0;
    setConn("online");
    // Catch up on anything that happened while the socket was down.
    refreshContacts();
    refreshGroups();
    if (state.activePeer) loadHistory(state.activePeer);
    else if (state.activeGroup) loadGroupHistory(state.activeGroup);
  };
  ws.onmessage = (e) => {
    let ev;
    try { ev = JSON.parse(e.data); } catch (err) { return; }
    handleEvent(ev);
  };
  ws.onclose = () => {
    if (state.ws !== ws) return;
    state.ws = null;
    scheduleReconnect();
  };
}

function scheduleReconnect() {
  setConn("reconnecting");
  const delay = Math.min(30000, 1000 * Math.pow(2, state.wsRetry));
  state.wsRetry += 1;
  clearTimeout(state.wsTimer);
  state.wsTimer = setTimeout(connectWS, delay);
}

function disconnectWS() {
  clearTimeout(state.wsTimer);
  if (state.ws) {
    const ws = state.ws;
    state.ws = null;
    ws.onclose = null;
    try { ws.close(); } catch (e) { /* already closed */ }
  }
}

function setConn(mode) {
  const box = $("conn");
  box.classList.remove("online", "reconnecting");
  const text = $("conn-text");
  if (mode === "online") {
    box.classList.add("online");
    text.textContent = "Подключено";
  } else if (mode === "reconnecting") {
    box.classList.add("reconnecting");
    text.textContent = "Переподключение";
  } else {
    text.textContent = "Подключение";
  }
}

function handleEvent(ev) {
  switch (ev.type) {
    case "message": {
      if (!ev.peer_id) return;
      if (!contactByPeer(ev.peer_id)) refreshContacts();
      appendLive(ev.peer_id, {
        body: ev.body || "",
        from_me: !!ev.from_me,
        status: "pending",
        msg_id: ev.msg_id || "",
        created_at: ev.time || new Date().toISOString(),
      });
      bumpUnread(ev);
      break;
    }
    case "delivered":
      markDelivered(ev.peer_id, ev.msg_id);
      break;
    case "read":
      markReadByPeer(ev.peer_id, ev.msg_id);
      break;
    case "typing":
      showTyping(ev.peer_id);
      break;
    case "presence": {
      const c = contactByPeer(ev.peer_id);
      if (c) {
        c.online = !!ev.online;
        renderContacts();
        if (ev.peer_id === state.activePeer) updateChatSub();
      }
      break;
    }
    case "contact":
      refreshContacts();
      if (ev.peer_id === state.activePeer) updateChatSub();
      break;
    case "group_message": {
      if (ev.group_id && ev.group_id === state.activeGroup) {
        appendGroupLive({
          body: ev.body || "",
          from_me: !!ev.from_me,
          status: "pending",
          msg_id: ev.msg_id || "",
          sender: ev.peer_id || "",
          created_at: ev.time || new Date().toISOString(),
        });
      } else {
        // Keep the sidebar fresh even for background groups.
        refreshGroups();
      }
      break;
    }
    case "group_updated":
      refreshGroups();
      if (ev.group_id && ev.group_id === state.activeGroup) updateGroupSub();
      break;
  }
}

function bumpUnread(ev) {
  if (!ev.peer_id || ev.from_me) return;
  const c = contactByPeer(ev.peer_id);
  if (!c) return;
  if (ev.peer_id === state.activePeer) {
    // The conversation is open on screen: count it as read immediately.
    markRead(ev.peer_id);
    return;
  }
  c.unread += 1;
  renderContacts();
}

function markDelivered(peer, msgId) {
  if (!peer || !msgId || peer !== state.activePeer) return;
  for (const node of $("messages").children) {
    if (node.dataset && node.dataset.msgId === msgId) {
      const st = node.querySelector(".status");
      // Never downgrade: a re-sent ACK must not flip read back to delivered.
      if (st && st.dataset.status === "pending") {
        st.textContent = "доставлено";
        st.dataset.status = "delivered";
      }
    }
  }
}

// markReadByPeer flips our bubbles to read after the peer's read receipt
// arrives. The receipt's msg_id is the wire id of the peer's latest message;
// everything we sent up to that bubble is read too, so every from-me bubble
// up to and including the target (in DOM order) is flipped. Bubbles after
// the target were sent after the receipt's snapshot and stay untouched; if
// the target is not in the open chat nothing is flipped.
function markReadByPeer(peer, msgId) {
  if (!peer || !msgId || peer !== state.activePeer) return;
  let target = null;
  for (const node of $("messages").children) {
    if (node.dataset && node.dataset.msgId === msgId) {
      target = node;
      break;
    }
  }
  if (!target) return;
  for (const node of $("messages").children) {
    if (node.classList && node.classList.contains("from-me")) {
      const st = node.querySelector(".status");
      // Never downgrade: a later receipt must not flip read back.
      if (st && st.dataset.status !== "read") {
        st.textContent = "прочитано";
        st.dataset.status = "read";
      }
    }
    if (node === target) break;
  }
}

// showTyping shows "печатает" under the chat title for TYPING_SHOW_MS after a
// typing signal from the active peer. Signals are ephemeral, so a missed one
// simply lets the hint expire.
function showTyping(peer) {
  if (!peer || peer !== state.activePeer) return;
  state.typingUntil = Date.now() + TYPING_SHOW_MS;
  updateChatSub();
  clearTimeout(state.typingTimer);
  state.typingTimer = setTimeout(() => {
    state.typingUntil = 0;
    if (peer === state.activePeer) updateChatSub();
  }, TYPING_SHOW_MS);
}

// --- groups ---------------------------------------------------------------------------

function aliasFor(peer) {
  const c = contactByPeer(peer);
  if (c && c.alias) return c.alias;
  if (peer === state.peerId) return "вы";
  return shortPeer(peer);
}

function groupById(gid) {
  return state.groups.find((g) => g.group_id === gid) || null;
}

async function refreshGroups() {
  let data;
  try {
    data = await api("/api/v1/groups");
    state.groups = data.groups || [];
  } catch (err) {
    if (err.message !== "unauthorized") {
      // Group failures must not break the contact list; the sidebar just
      // keeps its last known state.
    }
    return;
  }
  renderGroups();
  const g = groupById(state.activeGroup);
  if (g) {
    state.groupEpoch = g.epoch;
    state.groupMemberCount = g.members ? g.members.length : 0;
    updateGroupSub();
  }
}

function renderGroups() {
  const list = $("groups");
  list.replaceChildren();
  for (const g of state.groups) {
    list.appendChild(groupItem(g));
  }
  if (state.groups.length === 0) show("groups-empty");
  else hide("groups-empty");
}

function groupItem(g) {
  const li = el("li");
  const btn = el("button", "contact-item");
  btn.type = "button";
  btn.dataset.group = g.group_id;
  if (g.group_id === state.activeGroup) {
    btn.classList.add("active");
    btn.setAttribute("aria-current", "true");
  }

  const avatar = el("span", "avatar group-avatar");
  avatar.setAttribute("aria-hidden", "true");
  avatar.textContent = (g.name || "?").slice(0, 1);

  const body = el("span", "contact-body");
  const nameRow = el("span", "contact-name");
  nameRow.appendChild(el("span", "name", g.name || shortPeer(g.group_id)));
  body.appendChild(nameRow);
  const memberCount = g.members ? g.members.length : 0;
  body.appendChild(el("span", "contact-sub",
    memberCount + " " + pluralMembers(memberCount) + " · эпоха " + g.epoch));

  btn.appendChild(avatar);
  btn.appendChild(body);
  btn.addEventListener("click", () => openGroupChat(g.group_id));
  li.appendChild(btn);
  return li;
}

function pluralMembers(n) {
  const mod10 = n % 10;
  const mod100 = n % 100;
  if (mod10 === 1 && mod100 !== 11) return "участник";
  if (mod10 >= 2 && mod10 <= 4 && (mod100 < 12 || mod100 > 14)) return "участника";
  return "участников";
}

async function openGroupChat(gid) {
  const g = groupById(gid);
  if (!g) return;
  state.activeGroup = gid;
  state.activeGroupName = g.name || shortPeer(gid);
  state.groupEpoch = g.epoch;
  state.groupMemberCount = g.members ? g.members.length : 0;
  state.activePeer = "";
  state.seenGroupMsgIds = new Set();
  state.historyDirty = false;
  document.body.dataset.view = "chat";
  renderContacts();
  renderGroups();
  $("btn-members").hidden = false;
  $("btn-safety").hidden = true;

  $("chat-name").textContent = state.activeGroupName;
  $("chat-avatar").textContent = state.activeGroupName.slice(0, 1);
  updateGroupSub();
  hide("messages-error");
  hide("send-error");
  hide("chat-placeholder");
  show("chat-pane");

  await loadGroupHistory(gid);
}

function updateGroupSub() {
  const sub = $("chat-sub");
  sub.classList.remove("typing");
  sub.textContent = state.groupMemberCount + " " + pluralMembers(state.groupMemberCount) +
    " · эпоха ключа " + state.groupEpoch;
}

async function loadGroupHistory(gid) {
  const box = $("messages");
  state.historyLoading = true;
  state.historyDirty = false;
  box.replaceChildren();
  box.appendChild(el("div", "msg-loading", "Загрузка истории"));
  try {
    const data = await api("/api/v1/groups/" + encodeURIComponent(gid) + "/history");
    if (gid !== state.activeGroup) {
      state.historyLoading = false;
      return;
    }
    box.replaceChildren();
    state.seenGroupMsgIds = new Set();
    for (const m of data.messages || []) {
      box.appendChild(groupMessageEl(m));
      if (m.msg_id) state.seenGroupMsgIds.add(m.msg_id);
    }
    updateMessagesEmpty();
    scrollMessages();
    hide("messages-error");
  } catch (err) {
    if (err.message !== "unauthorized") {
      box.replaceChildren();
      $("messages-error").textContent = err.message;
      show("messages-error");
    }
  }
  state.historyLoading = false;
  if (state.historyDirty && gid === state.activeGroup) {
    await loadGroupHistory(gid);
  }
}

// groupMessageEl renders one group bubble with the author's name above it.
// Every string goes through textContent — never innerHTML.
function groupMessageEl(m) {
  const wrap = el("div", "msg " + (m.from_me ? "from-me" : "from-them"));
  if (m.msg_id) wrap.dataset.msgId = m.msg_id;
  if (!m.from_me) {
    const senderName = m.sender_alias || aliasFor(m.sender || "");
    wrap.appendChild(el("div", "sender-name", senderName));
  }
  wrap.appendChild(el("div", "bubble", m.body));
  const meta = el("div", "meta");
  meta.appendChild(el("span", "time", formatTime(m.created_at)));
  wrap.appendChild(meta);
  return wrap;
}

function appendGroupLive(m) {
  if (!state.activeGroup) return;
  if (m.msg_id) {
    if (state.seenGroupMsgIds.has(m.msg_id)) return;
    state.seenGroupMsgIds.add(m.msg_id);
  }
  if (state.historyLoading) {
    state.historyDirty = true;
    return;
  }
  $("messages").appendChild(groupMessageEl(m));
  updateMessagesEmpty();
  scrollMessages();
}

function showCreateGroupModal() {
  if (state.contacts.length === 0) {
    openModal("Создать группу", (body) => {
      body.appendChild(el("p", "hint", "Сначала добавьте хотя бы один контакт — группу можно создать только с участниками из контактов."));
    });
    return;
  }
  openModal("Создать группу", (body) => {
    const form = el("form");

    const nameField = el("div", "field");
    const nameLabel = el("label", null, "Название группы");
    nameLabel.htmlFor = "group-name";
    const nameInput = el("input");
    nameInput.id = "group-name";
    nameInput.maxLength = 64;
    nameInput.required = true;
    nameField.appendChild(nameLabel);
    nameField.appendChild(nameInput);

    const membersField = el("div", "field");
    membersField.appendChild(el("label", null, "Участники"));
    for (const c of state.contacts) {
      const row = el("label", "check-row");
      const cb = el("input");
      cb.type = "checkbox";
      cb.value = c.peer_id;
      row.appendChild(cb);
      row.appendChild(el("span", null, c.alias || shortPeer(c.peer_id)));
      membersField.appendChild(row);
    }

    const err = el("p", "error");
    err.hidden = true;
    const submit = el("button", "btn primary", "Создать");
    submit.type = "submit";
    const actions = el("div", "modal-actions");
    actions.appendChild(submit);

    form.appendChild(nameField);
    form.appendChild(membersField);
    form.appendChild(err);
    form.appendChild(actions);
    body.appendChild(form);

    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      err.hidden = true;
      const members = Array.from(membersField.querySelectorAll("input:checked"))
        .map((cb) => cb.value);
      if (members.length === 0) {
        err.textContent = "Отметьте хотя бы одного участника.";
        err.hidden = false;
        return;
      }
      submit.disabled = true;
      try {
        const res = await api("/api/v1/groups", {
          name: nameInput.value.trim(),
          members: members,
        });
        closeModal();
        await refreshGroups();
        openGroupChat(res.group_id);
      } catch (err2) {
        if (err2.message === "unauthorized") return;
        err.textContent = err2.message;
        err.hidden = false;
      } finally {
        submit.disabled = false;
      }
    });
  });
}

// showMembersModal manages the open group's membership: the epoch line,
// add-member checkboxes and per-member exclusion (creator-only on the wire).
function showMembersModal() {
  const gid = state.activeGroup;
  const g = groupById(gid);
  if (!g) return;
  openModal("Участники группы «" + (g.name || shortPeer(gid)) + "»", (body) => {
    body.appendChild(el("p", "epoch-line", "Текущая эпоха ключа: " + g.epoch));
    body.appendChild(el("p", "hint",
      "При исключении участника ключ группы ротируется: новый ключ получают только оставшиеся участники."));

    const memberList = el("div", "member-list");
    body.appendChild(memberList);

    const err = el("p", "error");
    err.hidden = true;

    const addField = el("div", "field");
    addField.appendChild(el("label", null, "Добавить участника"));
    const addSelect = el("select");
    for (const c of state.contacts) {
      const opt = el("option", null, c.alias || shortPeer(c.peer_id));
      opt.value = c.peer_id;
      addSelect.appendChild(opt);
    }
    addField.appendChild(addSelect);
    const addBtn = el("button", "btn primary", "Добавить");
    addBtn.type = "button";
    addBtn.addEventListener("click", async () => {
      if (!addSelect.value) return;
      addBtn.disabled = true;
      try {
        await api("/api/v1/groups/" + encodeURIComponent(gid) + "/members",
          { peer: addSelect.value });
        await refreshGroups();
        closeModal();
        showMembersModal();
      } catch (e) {
        if (e.message !== "unauthorized") {
          err.textContent = e.message;
          err.hidden = false;
        }
      } finally {
        addBtn.disabled = false;
      }
    });
    addField.appendChild(addBtn);

    body.appendChild(addField);
    body.appendChild(err);

    function renderMembers() {
      const current = groupById(gid);
      if (!current) return;
      memberList.replaceChildren();
      for (const peer of current.members || []) {
        const row = el("div", "member-row");
        row.appendChild(el("span", "who", aliasFor(peer)));
        row.appendChild(el("span", "peer-sub", peer === state.peerId ? "это вы" : shortPeer(peer)));
        // Member exclusion is creator-only (mirrors the wire-side check).
        if (current.creator_peer_id === state.peerId && peer !== state.peerId) {
          const kick = el("button", "btn subtle danger", "Исключить");
          kick.type = "button";
          kick.addEventListener("click", async () => {
            kick.disabled = true;
            try {
              await api("/api/v1/groups/" + encodeURIComponent(gid) + "/members/" +
                encodeURIComponent(peer), undefined, "DELETE");
              await refreshGroups();
              closeModal();
              showMembersModal();
            } catch (e) {
              if (e.message !== "unauthorized") {
                err.textContent = e.message;
                err.hidden = false;
              }
              kick.disabled = false;
            }
          });
          row.appendChild(kick);
        }
        memberList.appendChild(row);
      }
    }
    renderMembers();
  });
}

// --- modals ------------------------------------------------------------------------------

let lastFocused = null;

function openModal(title, build) {
  lastFocused = document.activeElement;
  $("modal-title").textContent = title;
  const body = $("modal-body");
  body.replaceChildren();
  build(body);
  $("modal-backdrop").hidden = false;
  const target = body.querySelector("textarea, input, button") || $("modal-close");
  target.focus();
}

function closeModal() {
  $("modal-backdrop").hidden = true;
  if (lastFocused && typeof lastFocused.focus === "function") lastFocused.focus();
}

$("modal-close").addEventListener("click", closeModal);

$("modal-backdrop").addEventListener("mousedown", (e) => {
  if (e.target === $("modal-backdrop")) closeModal();
});

document.addEventListener("keydown", (e) => {
  if (e.key === "Escape" && !$("modal-backdrop").hidden) closeModal();
});

// Keep Tab focus inside the open dialog.
$("modal-backdrop").addEventListener("keydown", (e) => {
  if (e.key !== "Tab") return;
  const focusables = $("modal-backdrop").querySelectorAll(
    "button:not([disabled]), input, textarea, [tabindex]:not([tabindex='-1'])");
  if (focusables.length === 0) return;
  const first = focusables[0];
  const last = focusables[focusables.length - 1];
  if (e.shiftKey && document.activeElement === first) {
    e.preventDefault();
    last.focus();
  } else if (!e.shiftKey && document.activeElement === last) {
    e.preventDefault();
    first.focus();
  }
});

function showInviteModal() {
  openModal("Мой invite", async (body) => {
    body.appendChild(el("p", "hint",
      "Строка invite содержит адрес и публичные ключи этого узла. Отправьте её контакту по другому каналу."));
    const ta = el("textarea", "mono");
    ta.rows = 5;
    ta.readOnly = true;
    ta.value = "Загрузка";
    const copyBtn = el("button", "btn primary", "Скопировать");
    copyBtn.type = "button";
    copyBtn.disabled = true;
    const actions = el("div", "modal-actions");
    actions.appendChild(copyBtn);
    const err = el("p", "error");
    err.hidden = true;
    body.appendChild(ta);
    body.appendChild(actions);
    body.appendChild(err);

    copyBtn.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(ta.value);
        copyBtn.textContent = "Скопировано";
      } catch (e) {
        ta.focus();
        ta.select();
        copyBtn.textContent = "Выделено, скопируйте вручную";
      }
      setTimeout(() => { copyBtn.textContent = "Скопировать"; }, 2000);
    });

    try {
      const data = await api("/api/v1/invite");
      ta.value = data.invite;
      copyBtn.disabled = false;
    } catch (e) {
      if (e.message === "unauthorized") { closeModal(); return; }
      ta.remove();
      actions.remove();
      err.textContent = e.message;
      err.hidden = false;
    }
  });
}

function showAddContactModal() {
  openModal("Добавить контакт", (body) => {
    const form = el("form");

    const invField = el("div", "field");
    const invLabel = el("label", null, "Invite-строка");
    invLabel.htmlFor = "add-invite";
    const invInput = el("textarea", "mono");
    invInput.id = "add-invite";
    invInput.rows = 4;
    invInput.placeholder = "p2pchat1:...";
    invInput.spellcheck = false;
    invField.appendChild(invLabel);
    invField.appendChild(invInput);

    const aliasField = el("div", "field");
    const aliasLabel = el("label", null, "Имя контакта, необязательно");
    aliasLabel.htmlFor = "add-alias";
    const aliasInput = el("input");
    aliasInput.id = "add-alias";
    aliasInput.maxLength = 64;
    aliasField.appendChild(aliasLabel);
    aliasField.appendChild(aliasInput);

    const err = el("p", "error");
    err.hidden = true;
    const submit = el("button", "btn primary", "Добавить");
    submit.type = "submit";
    const actions = el("div", "modal-actions");
    actions.appendChild(submit);

    form.appendChild(invField);
    form.appendChild(aliasField);
    form.appendChild(err);
    form.appendChild(actions);
    body.appendChild(form);

    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      err.hidden = true;
      submit.disabled = true;
      try {
        const c = await api("/api/v1/contacts", {
          invite: invInput.value.trim(),
          alias: aliasInput.value.trim(),
        });
        closeModal();
        await refreshContacts();
        openChat(c.peer_id);
      } catch (err2) {
        if (err2.message === "unauthorized") return;
        err.textContent = err2.message;
        err.hidden = false;
      } finally {
        submit.disabled = false;
      }
    });
  });
}

function showSafetyModal() {
  const peer = state.activePeer;
  if (!peer) return;
  openModal("Safety Number", async (body) => {
    body.appendChild(el("p", "hint",
      "Сравните этот номер с номером на устройстве контакта по другому каналу. Если номера совпадают, отметьте контакт как сверенный."));
    const num = el("p", "safety-number", "Загрузка");
    const stateLine = el("p", "verify-state");
    const toggleBtn = el("button", "btn primary");
    toggleBtn.type = "button";
    const actions = el("div", "modal-actions");
    actions.appendChild(toggleBtn);
    const err = el("p", "error");
    err.hidden = true;
    body.appendChild(num);
    body.appendChild(stateLine);
    body.appendChild(actions);
    body.appendChild(err);

    let verified = false;

    function renderControls() {
      toggleBtn.textContent = verified ? "Снять отметку" : "Отметить как сверенный";
      stateLine.textContent = verified
        ? "Контакт отмечен как сверенный."
        : "Контакт ещё не сверялся.";
    }

    try {
      const data = await api("/api/v1/safety?peer=" + encodeURIComponent(peer));
      num.textContent = data.safety_number;
      verified = !!data.verified;
      renderControls();
    } catch (e) {
      if (e.message === "unauthorized") { closeModal(); return; }
      num.remove();
      stateLine.remove();
      actions.remove();
      err.textContent = e.message;
      err.hidden = false;
      return;
    }

    toggleBtn.addEventListener("click", async () => {
      toggleBtn.disabled = true;
      try {
        await api("/api/v1/verify", { peer, verified: !verified });
        verified = !verified;
        const c = contactByPeer(peer);
        if (c) c.verified = verified;
        renderControls();
        renderContacts();
        updateChatSub();
      } catch (e2) {
        if (e2.message !== "unauthorized") {
          err.textContent = e2.message;
          err.hidden = false;
        }
      } finally {
        toggleBtn.disabled = false;
      }
    });
  });
}

// --- wiring -------------------------------------------------------------------------------

$("btn-invite").addEventListener("click", showInviteModal);
$("btn-add").addEventListener("click", showAddContactModal);
$("btn-safety").addEventListener("click", showSafetyModal);
$("btn-group-create").addEventListener("click", showCreateGroupModal);
$("btn-members").addEventListener("click", showMembersModal);

boot();