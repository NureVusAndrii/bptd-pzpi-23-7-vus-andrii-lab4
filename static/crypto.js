const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true });

function modPow(base, exponent, modulus) {
    let result = 1n;
    base %= modulus;
    while (exponent > 0n) {
        if (exponent & 1n) {
            result = result * base % modulus;
        }
        base = base * base % modulus;
        exponent >>= 1n;
    }
    return result;
}

function toHex(bytes) {
    return Array.from(new Uint8Array(bytes), x => x.toString(16).padStart(2, "0")).join("");
}

function fromHex(hex) {
    if (hex.length % 2 || !/^[0-9a-f]+$/i.test(hex)) {
        throw new Error("Некоректний HEX");
    }
    return Uint8Array.from(hex.match(/../g), x => parseInt(x, 16));
}

function generateKeys(p, g) {
    const random = crypto.getRandomValues(new Uint8Array(32));
    const privateKey = BigInt("0x" + toHex(random)) + 2n;
    const publicKey = modPow(g, privateKey, p);
    return { privateKey, publicKey: publicKey.toString(16).padStart(512, "0") };
}

async function deriveKey(p, privateKey, peerPublicKey, myId, peerId) {
    const y = BigInt("0x" + peerPublicKey);
    if (y < 2n || y > p - 2n || modPow(y, (p - 1n) / 2n, p) !== 1n) {
        throw new Error("Некоректний відкритий ключ співрозмовника");
    }
    const secret = modPow(y, privateKey, p);
    const secretBytes = fromHex(secret.toString(16).padStart(512, "0"));
    const material = await crypto.subtle.importKey("raw", secretBytes, "HKDF", false, ["deriveKey"]);
    const info = encoder.encode("lab4:" + [myId, peerId].sort().join(":"));
    const key = await crypto.subtle.deriveKey(
        { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(32), info },
        material, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]
    );
    const fingerprint = toHex(await crypto.subtle.digest("SHA-256", secretBytes)).slice(0, 24);
    return { key, fingerprint };
}

function aad(from, to) {
    return encoder.encode(from + ":" + to);
}

async function encryptMessage(text, key, from, to) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ciphertext = await crypto.subtle.encrypt(
        { name: "AES-GCM", iv, additionalData: aad(from, to) },
        key, encoder.encode(text)
    );
    return { to, iv: toHex(iv), ciphertext: toHex(ciphertext) };
}

async function decryptMessage(packet, key) {
    const plaintext = await crypto.subtle.decrypt(
        { name: "AES-GCM", iv: fromHex(packet.iv), additionalData: aad(packet.from, packet.to) },
        key, fromHex(packet.ciphertext)
    );
    return decoder.decode(plaintext);
}
