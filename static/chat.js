const $ = id => document.getElementById(id);
let session = null;
let peers = [];
let timer = null;
let polling = false;
let sending = false;
const keyCache = new Map();

async function api(path, body) {
    const headers = {};
    if (session) headers.Authorization = "Bearer " + session.token;
    if (body !== undefined) headers["Content-Type"] = "application/json";
    const response = await fetch(path, {
        method: body === undefined ? "GET" : "POST",
        headers,
        body: body === undefined ? undefined : JSON.stringify(body)
    });
    const data = await response.json();
    if (!response.ok) {
        const error = new Error(data.error || "Помилка сервера");
        error.status = response.status;
        throw error;
    }
    return data;
}

function status(id, text, error = false) {
    $(id).textContent = text;
    $(id).classList.toggle("error", error);
}

async function pairKey(peer) {
    const index = peer.id + ":" + peer.publicKey;
    if (!keyCache.has(index)) {
        keyCache.set(index, deriveKey(session.p, session.privateKey, peer.publicKey, session.id, peer.id));
    }
    return keyCache.get(index);
}

async function updateUsers(users) {
    const next = users.filter(user => user.id !== session.id);
    const changed = JSON.stringify(next) !== JSON.stringify(peers);
    peers = next;
    $("count").textContent = users.length;
    if (!changed && $("participants").childElementCount > 0) return;

    const container = $("participants");
    container.replaceChildren();
    const previous = $("recipient").value;
    $("recipient").replaceChildren(new Option("Усій кімнаті", "all"));

    for (const peer of peers) {
        const { fingerprint } = await pairKey(peer);
        const row = document.createElement("div");
        row.className = "participant";
        const name = document.createElement("strong");
        name.textContent = peer.name;
        const label = document.createElement("div");
        label.textContent = "Відбиток спільного секрету";
        label.className = "subtitle";
        const hash = document.createElement("div");
        hash.className = "fingerprint";
        hash.textContent = fingerprint;
        const details = document.createElement("details");
        const summary = document.createElement("summary");
        summary.textContent = "Переглянути ключ";
        const pre = document.createElement("pre");
        pre.textContent = peer.publicKey;
        details.append(summary, pre);
        row.append(name, label, hash, details);
        container.append(row);
        $("recipient").add(new Option(peer.name, peer.id));
    }

    if (!peers.length) {
        const hint = document.createElement("p");
        hint.className = "subtitle";
        hint.textContent = "Поки що інших учасників немає.";
        container.append(hint);
    }
    if (Array.from($("recipient").options).some(o => o.value === previous)) {
        $("recipient").value = previous;
    }
}

function addMessage(name, text, time, own = false) {
    $("empty").hidden = true;
    const item = document.createElement("article");
    item.className = own ? "message own" : "message";
    const meta = document.createElement("div");
    meta.className = "meta";
    meta.textContent = name + " · " + new Date(time).toLocaleTimeString("uk-UA");
    const body = document.createElement("p");
    body.className = "body";
    body.textContent = text;
    item.append(meta, body);
    $("messages").append(item);
    $("messages").scrollTop = $("messages").scrollHeight;
}

async function poll() {
    if (!session || polling) return;
    polling = true;
    try {
        const data = await api("/api/state");
        await updateUsers(data.users);
        for (const packet of data.messages) {
            try {
                const { key } = await pairKey({ id: packet.from, publicKey: packet.publicKey });
                const text = await decryptMessage(packet, key);
                addMessage(packet.name, text, packet.time);
            } catch {
                addMessage(packet.name, "Не вдалося перевірити або дешифрувати повідомлення", packet.time);
            }
        }
        status("connection", "У мережі");
    } catch (error) {
        status("connection", error.message, true);
        if (error.status === 401) reset();
    } finally {
        polling = false;
    }
}

function showPackets(packets, recipients) {
    $("wire").replaceChildren();
    $("wire-empty").textContent = "Останнє надсилання. Кожному отримувачу — власний пакет.";
    for (const packet of packets) {
        const item = document.createElement("div");
        item.className = "packet";
        const name = document.createElement("strong");
        name.textContent = recipients.find(p => p.id === packet.to).name;
        const pre = document.createElement("pre");
        pre.textContent = "IV: " + packet.iv + "\nC:  " + packet.ciphertext;
        item.append(name, pre);
        $("wire").append(item);
    }
}

$("join-form").addEventListener("submit", async event => {
    event.preventDefault();
    const button = $("join-form").querySelector("button");
    button.disabled = true;
    status("join-status", "Формування ключів...");
    try {
        const name = $("name").value.trim();
        const params = await api("/api/params");
        const p = BigInt("0x" + params.p);
        const keys = generateKeys(p, BigInt(params.g));
        const login = await api("/api/join", { name, publicKey: keys.publicKey });
        session = { ...login, ...keys, p, name };
        $("my-name").textContent = name;
        $("my-public").textContent = keys.publicKey;
        $("join-panel").hidden = true;
        $("chat-panel").hidden = false;
        $("leave").hidden = false;
        status("join-status", "");
        await poll();
        timer = setInterval(poll, 1200);
    } catch (error) {
        status("join-status", error.message, true);
    } finally {
        button.disabled = false;
    }
});

$("send-form").addEventListener("submit", async event => {
    event.preventDefault();
    if (!session || sending) return;
    const text = $("message").value.trim();
    if (!text) return;
    if (encoder.encode(text).length > 4000) {
        return status("send-status", "Повідомлення надто довге", true);
    }
    const selected = $("recipient").value;
    const targets = selected === "all" ? [...peers] : peers.filter(p => p.id === selected);
    if (!targets.length) return status("send-status", "Немає отримувачів", true);
    sending = true;
    $("send-button").disabled = true;
    try {
        const packets = [];
        for (const peer of targets) {
            const { key } = await pairKey(peer);
            packets.push(await encryptMessage(text, key, session.id, peer.id));
        }
        await api("/api/send", { packets });
        addMessage("Ви → " + (selected === "all" ? "Усім" : targets[0].name), text, Date.now(), true);
        showPackets(packets, targets);
        $("message").value = "";
        status("send-status", "Надіслано: " + targets.length);
    } catch (error) {
        status("send-status", error.message, true);
    } finally {
        sending = false;
        $("send-button").disabled = false;
    }
});

function reset() {
    clearInterval(timer);
    session = null;
    peers = [];
    keyCache.clear();
    $("participants").replaceChildren();
    $("messages").querySelectorAll(".message").forEach(e => e.remove());
    $("empty").hidden = false;
    $("wire").replaceChildren();
    $("wire-empty").textContent = "Надішліть повідомлення, щоб побачити IV і шифротекст.";
    $("chat-panel").hidden = true;
    $("join-panel").hidden = false;
    $("leave").hidden = true;
    $("message").value = "";
    status("send-status", "");
}

$("leave").addEventListener("click", async () => {
    if (!session || sending || polling) {
        return status("send-status", "Зачекайте завершення запиту");
    }
    try {
        await api("/api/leave", {});
        reset();
    } catch (error) {
        status("send-status", error.message, true);
    }
});
