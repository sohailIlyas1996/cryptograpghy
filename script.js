"use strict";

const optionButtons = document.querySelectorAll(".option-button");
const cards = {
  intro: document.getElementById("intro-card"),
  symmetric: document.getElementById("symmetric-card"),
  asymmetric: document.getElementById("asymmetric-card"),
  hashing: document.getElementById("hashing-card"),
};

const showCard = (mode) => {
  Object.entries(cards).forEach(([key, element]) => {
    if (!element) {
      return;
    }
    element.classList.toggle("hidden", key !== mode);
  });
  optionButtons.forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.mode === mode);
  });
};

optionButtons.forEach((button) =>
  button.addEventListener("click", () => {
    const mode = button.dataset.mode;
    showCard(mode);
  })
);

// Symmetric encryption: Caesar cipher
const symmetricMessage = document.getElementById("symmetric-message");
const symmetricKey = document.getElementById("symmetric-key");
const symmetricOutput = document.getElementById("symmetric-output");

const caesarShift = (input, shift) => {
  const normalizedShift = ((shift % 26) + 26) % 26;
  return input
    .split("")
    .map((char) => {
      if (/[a-z]/.test(char)) {
        const base = "a".charCodeAt(0);
        return String.fromCharCode(
          ((char.charCodeAt(0) - base + normalizedShift) % 26) + base
        );
      }
      if (/[A-Z]/.test(char)) {
        const base = "A".charCodeAt(0);
        return String.fromCharCode(
          ((char.charCodeAt(0) - base + normalizedShift) % 26) + base
        );
      }
      return char;
    })
    .join("");
};

document.getElementById("symmetric-encrypt").addEventListener("click", () => {
  const message = symmetricMessage.value;
  const shift = parseInt(symmetricKey.value, 10) || 0;
  const encrypted = caesarShift(message, shift);
  symmetricOutput.textContent = encrypted || "(no message)";
});

document.getElementById("symmetric-decrypt").addEventListener("click", () => {
  const message = symmetricMessage.value;
  const shift = parseInt(symmetricKey.value, 10) || 0;
  const decrypted = caesarShift(message, -shift);
  symmetricOutput.textContent = decrypted || "(no message)";
});

// Asymmetric encryption using Web Crypto API (RSA-OAEP)
const asymmetricMessage = document.getElementById("asymmetric-message");
const asymmetricPublicKeyDisplay = document.getElementById(
  "asymmetric-public-key"
);
const asymmetricEncryptedDisplay = document.getElementById("asymmetric-output");
const asymmetricDecryptedDisplay = document.getElementById(
  "asymmetric-decrypted"
);

let rsaKeyPair = null;
let encryptedBuffer = null;

const arrayBufferToBase64 = (buffer) => {
  const bytes = new Uint8Array(buffer);
  let binary = "";
  bytes.forEach((byte) => {
    binary += String.fromCharCode(byte);
  });
  return btoa(binary);
};

const formatKey = (binaryDer) => {
  const base64Key = arrayBufferToBase64(binaryDer);
  const keyLines = base64Key.match(/.{1,64}/g) || [];
  return [
    "-----BEGIN PUBLIC KEY-----",
    ...keyLines,
    "-----END PUBLIC KEY-----",
  ].join("\n");
};

const ensureWebCrypto = () => {
  if (!window.crypto || !window.crypto.subtle) {
    throw new Error(
      "Web Crypto API not supported in this browser. Try a modern browser like Chrome, Edge, or Firefox."
    );
  }
};

document
  .getElementById("asymmetric-generate")
  .addEventListener("click", async () => {
    try {
      ensureWebCrypto();
      asymmetricPublicKeyDisplay.textContent = "Generating key pair...";
      asymmetricEncryptedDisplay.textContent = "";
      asymmetricDecryptedDisplay.textContent = "";
      encryptedBuffer = null;

      rsaKeyPair = await window.crypto.subtle.generateKey(
        {
          name: "RSA-OAEP",
          modulusLength: 2048,
          publicExponent: new Uint8Array([0x01, 0x00, 0x01]),
          hash: "SHA-256",
        },
        true,
        ["encrypt", "decrypt"]
      );

      const publicKeyDer = await window.crypto.subtle.exportKey(
        "spki",
        rsaKeyPair.publicKey
      );

      asymmetricPublicKeyDisplay.textContent = formatKey(publicKeyDer);
    } catch (error) {
      asymmetricPublicKeyDisplay.textContent = error.message;
    }
  });

document
  .getElementById("asymmetric-encrypt")
  .addEventListener("click", async () => {
    try {
      if (!rsaKeyPair) {
        throw new Error("Generate a key pair first.");
      }
      ensureWebCrypto();
      const message = asymmetricMessage.value;
      if (!message) {
        throw new Error("Enter a message to encrypt.");
      }

      const encoded = new TextEncoder().encode(message);
      encryptedBuffer = await window.crypto.subtle.encrypt(
        {
          name: "RSA-OAEP",
        },
        rsaKeyPair.publicKey,
        encoded
      );

      asymmetricEncryptedDisplay.textContent =
        arrayBufferToBase64(encryptedBuffer);
      asymmetricDecryptedDisplay.textContent = "";
    } catch (error) {
      asymmetricEncryptedDisplay.textContent = error.message;
    }
  });

document
  .getElementById("asymmetric-decrypt")
  .addEventListener("click", async () => {
    try {
      if (!rsaKeyPair) {
        throw new Error("Generate a key pair first.");
      }
      if (!encryptedBuffer) {
        throw new Error("Encrypt a message first.");
      }
      ensureWebCrypto();

      const decryptedBuffer = await window.crypto.subtle.decrypt(
        {
          name: "RSA-OAEP",
        },
        rsaKeyPair.privateKey,
        encryptedBuffer
      );

      const decryptedMessage = new TextDecoder().decode(decryptedBuffer);
      asymmetricDecryptedDisplay.textContent = decryptedMessage;
    } catch (error) {
      asymmetricDecryptedDisplay.textContent = error.message;
    }
  });

// Hashing using SHA-256
const hashingMessage = document.getElementById("hashing-message");
const hashingOutput = document.getElementById("hashing-output");

const bufferToHex = (buffer) =>
  Array.from(new Uint8Array(buffer))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");

document
  .getElementById("hashing-generate")
  .addEventListener("click", async () => {
    try {
      ensureWebCrypto();
      const message = hashingMessage.value;
      if (!message) {
        hashingOutput.textContent = "(no message)";
        return;
      }
      const encoded = new TextEncoder().encode(message);
      const hashBuffer = await window.crypto.subtle.digest("SHA-256", encoded);
      hashingOutput.textContent = bufferToHex(hashBuffer);
    } catch (error) {
      hashingOutput.textContent = error.message;
    }
  });

// Highlight intro by default
showCard("intro");
