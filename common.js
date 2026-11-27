// Спільні функції для клієнта і сервера: передача повідомлень, генерація ключів, шифрування.
const crypto = require('crypto');

// Кожне повідомлення - один рядок JSON, що закінчується символом нового рядка.
function send(socket, msg) {
  socket.write(JSON.stringify(msg) + '\n');
}

// Читаємо з сокета повідомлення по одному (рядок = одне повідомлення).
function onMessages(socket, handler) {
  let buffer = '';
  socket.on('data', (chunk) => {
    buffer += chunk.toString('utf8');
    let idx;
    while ((idx = buffer.indexOf('\n')) !== -1) {
      const line = buffer.slice(0, idx);
      buffer = buffer.slice(idx + 1);
      if (line.trim()) handler(JSON.parse(line));
    }
  });
}

// Крок 5: ключі сеансу з clientRandom + serverRandom + premaster (HKDF-SHA256).
// Отримуємо 64 байти: перші 32 - ключ клієнта, наступні 32 - ключ сервера.
function deriveSessionKeys(clientRandom, serverRandom, premaster) {
  const salt = Buffer.concat([Buffer.from(clientRandom, 'hex'), Buffer.from(serverRandom, 'hex')]);
  const keyMaterial = Buffer.from(crypto.hkdfSync('sha256', premaster, salt, 'tls-imitation session keys', 64));
  return {
    clientKey: keyMaterial.subarray(0, 32),
    serverKey: keyMaterial.subarray(32, 64),
  };
}

// Симетричне шифрування AES-256-GCM (новий випадковий IV для кожного повідомлення).
function encrypt(key, data) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const ciphertext = Buffer.concat([cipher.update(data), cipher.final()]);
  return {
    iv: iv.toString('hex'),
    data: ciphertext.toString('base64'),
    tag: cipher.getAuthTag().toString('hex'),
  };
}

function decrypt(key, packet) {
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(packet.iv, 'hex'));
  decipher.setAuthTag(Buffer.from(packet.tag, 'hex'));
  return Buffer.concat([decipher.update(Buffer.from(packet.data, 'base64')), decipher.final()]);
}

function short(text, n = 64) {
  return text.length > n ? text.slice(0, n) + '...' : text;
}

function log(who, text) {
  console.log(`[${who}] ${text}`);
}

module.exports = { send, onMessages, deriveSessionKeys, encrypt, decrypt, short, log };
