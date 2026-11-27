// Сервер: відповідає на рукостискання, далі приймає та надсилає зашифровані повідомлення.
const net = require('net');
const fs = require('fs');
const path = require('path');
const readline = require('readline');
const crypto = require('crypto');
const { send, onMessages, deriveSessionKeys, encrypt, decrypt, short, log } = require('./common');

const PORT = 4433;
const ME = 'СЕРВЕР';

const server = net.createServer((socket) => {
  log(ME, `Клієнт підключився: ${socket.remoteAddress}:${socket.remotePort}`);

  let clientRandom, serverRandom, privateKey, keys;
  let ready = false;

  onMessages(socket, (msg) => {
    // Крок 1 (отримання): "привіт" від клієнта
    if (msg.type === 'client_hello') {
      clientRandom = msg.random;
      log(ME, `Крок 1. Отримано "${msg.text}" від клієнта, clientRandom = ${clientRandom}`);

      // Крок 2: "привіт сервера" + відкритий ключ
      serverRandom = crypto.randomBytes(32).toString('hex');
      const pair = crypto.generateKeyPairSync('rsa', {
        modulusLength: 2048,
        publicKeyEncoding: { type: 'spki', format: 'pem' },
        privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
      });
      privateKey = pair.privateKey;
      log(ME, 'Крок 2. Згенеровано пару ключів RSA-2048 (private залишається на сервері)');
      log(ME, `Крок 2. serverRandom = ${serverRandom}`);
      log(ME, 'Крок 2. Надсилаю "привіт сервера" з відкритим ключем:\n' + pair.publicKey.trim());
      send(socket, { type: 'server_hello', text: 'привіт сервера', random: serverRandom, publicKey: pair.publicKey });
      return;
    }

    // Крок 4: отримуємо зашифрований premaster і розшифровуємо приватним ключем
    if (msg.type === 'premaster') {
      log(ME, `Крок 4. Отримано зашифрований premaster: ${short(msg.encrypted)}`);
      const premaster = crypto.privateDecrypt(
        { key: privateKey, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' },
        Buffer.from(msg.encrypted, 'base64')
      );
      log(ME, `Крок 4. Розшифровано premaster = ${premaster.toString('hex')}`);

      // Крок 5: ключі сеансу
      keys = deriveSessionKeys(clientRandom, serverRandom, premaster);
      log(ME, `Крок 5. Ключ сеансу клієнта = ${keys.clientKey.toString('hex')}`);
      log(ME, `Крок 5. Ключ сеансу сервера = ${keys.serverKey.toString('hex')}`);
      return;
    }

    // Крок 6: "готовий" від клієнта, відповідаємо своїм "готовий"
    if (msg.type === 'finished') {
      const text = decrypt(keys.clientKey, msg.payload).toString('utf8');
      log(ME, `Крок 6. Отримано зашифроване "готовий" від клієнта, розшифровано: "${text}"`);
      if (text !== 'готовий') {
        log(ME, 'Помилка: ключі не збігаються, з\'єднання розірвано');
        socket.destroy();
        return;
      }
      const payload = encrypt(keys.serverKey, Buffer.from('готовий', 'utf8'));
      log(ME, `Крок 6. Надсилаю "готовий", зашифроване ключем сеансу: ${payload.data}`);
      send(socket, { type: 'finished', payload });
      ready = true;
      log(ME, 'Крок 7. Рукостискання завершено. Далі зв\'язок шифрується ключами сеансу.');
      log(ME, 'Введіть повідомлення для клієнта і натисніть Enter.');
      startChat(socket, keys);
      return;
    }

    // Захищений канал: повідомлення чату та файли
    if (msg.type === 'data' && ready) {
      log(ME, `Отримано зашифрований пакет: ${short(msg.payload.data)}`);
      const plain = JSON.parse(decrypt(keys.clientKey, msg.payload).toString('utf8'));
      if (plain.kind === 'chat') {
        log(ME, `Розшифроване повідомлення від клієнта: "${plain.text}"`);
      } else if (plain.kind === 'file') {
        const out = path.join(__dirname, 'received_' + path.basename(plain.name));
        fs.writeFileSync(out, Buffer.from(plain.content, 'base64'));
        log(ME, `Отримано файл "${plain.name}" (${plain.size} байт), збережено як ${path.basename(out)}`);
      }
    }
  });

  socket.on('close', () => {
    log(ME, 'Клієнт відключився');
    process.exit(0);
  });
});

function startChat(socket, keys) {
  const rl = readline.createInterface({ input: process.stdin });
  rl.on('line', (line) => {
    if (!line.trim()) return;
    const payload = encrypt(keys.serverKey, Buffer.from(JSON.stringify({ kind: 'chat', text: line }), 'utf8'));
    log(ME, `Надіслано зашифровано: ${short(payload.data)}`);
    send(socket, { type: 'data', payload });
  });
}

server.listen(PORT, () => log(ME, `Сервер запущено на порту ${PORT}, очікую клієнта...`));
