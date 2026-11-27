// Клієнт: ініціює рукостискання, далі надсилає зашифровані повідомлення та файли.
const net = require('net');
const fs = require('fs');
const path = require('path');
const readline = require('readline');
const crypto = require('crypto');
const { send, onMessages, deriveSessionKeys, encrypt, decrypt, short, log } = require('./common');

const PORT = 4433;
const ME = 'КЛІЄНТ';

let clientRandom, serverRandom, keys;
let ready = false;

const socket = net.connect(PORT, '127.0.0.1', () => {
  log(ME, `Підключено до сервера 127.0.0.1:${PORT}`);

  // Крок 1: "привіт" з випадковим рядком
  clientRandom = crypto.randomBytes(32).toString('hex');
  log(ME, `Крок 1. Надсилаю "привіт", clientRandom = ${clientRandom}`);
  send(socket, { type: 'client_hello', text: 'привіт', random: clientRandom });
});

onMessages(socket, (msg) => {
  // Крок 2 (отримання): "привіт сервера" з відкритим ключем
  if (msg.type === 'server_hello') {
    serverRandom = msg.random;
    log(ME, `Крок 2. Отримано "${msg.text}", serverRandom = ${serverRandom}`);
    log(ME, 'Крок 2. Отримано відкритий ключ сервера:\n' + msg.publicKey.trim());

    // Крок 3: у базовому варіанті сертифікат не перевіряється
    log(ME, 'Крок 3. Перевірку сертифіката в центрі сертифікації пропущено (базовий варіант)');

    // Крок 4: premaster, зашифрований відкритим ключем сервера
    const premaster = crypto.randomBytes(48);
    log(ME, `Крок 4. Згенеровано premaster = ${premaster.toString('hex')}`);
    const encrypted = crypto.publicEncrypt(
      { key: msg.publicKey, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' },
      premaster
    ).toString('base64');
    log(ME, `Крок 4. Надсилаю premaster, зашифрований відкритим ключем сервера: ${short(encrypted)}`);
    send(socket, { type: 'premaster', encrypted });

    // Крок 5: ключі сеансу
    keys = deriveSessionKeys(clientRandom, serverRandom, premaster);
    log(ME, `Крок 5. Ключ сеансу клієнта = ${keys.clientKey.toString('hex')}`);
    log(ME, `Крок 5. Ключ сеансу сервера = ${keys.serverKey.toString('hex')}`);

    // Крок 6: "готовий", зашифроване ключем сеансу
    const payload = encrypt(keys.clientKey, Buffer.from('готовий', 'utf8'));
    log(ME, `Крок 6. Надсилаю "готовий", зашифроване ключем сеансу: ${payload.data}`);
    send(socket, { type: 'finished', payload });
    return;
  }

  if (msg.type === 'finished') {
    const text = decrypt(keys.serverKey, msg.payload).toString('utf8');
    log(ME, `Крок 6. Отримано зашифроване "готовий" від сервера, розшифровано: "${text}"`);
    if (text !== 'готовий') {
      log(ME, 'Помилка: ключі не збігаються, з\'єднання розірвано');
      socket.destroy();
      return;
    }
    ready = true;
    log(ME, 'Крок 7. Рукостискання завершено. Далі зв\'язок шифрується ключами сеансу.');
    log(ME, 'Введіть повідомлення і натисніть Enter. Щоб надіслати файл: /file назва_файлу. Вихід: /exit');
    startChat();
    return;
  }

  if (msg.type === 'data' && ready) {
    log(ME, `Отримано зашифрований пакет: ${short(msg.payload.data)}`);
    const plain = JSON.parse(decrypt(keys.serverKey, msg.payload).toString('utf8'));
    log(ME, `Розшифроване повідомлення від сервера: "${plain.text}"`);
  }
});

function startChat() {
  const rl = readline.createInterface({ input: process.stdin });
  rl.on('line', (line) => {
    line = line.trim();
    if (!line) return;
    if (line === '/exit') {
      socket.end();
      process.exit(0);
    }
    let body;
    if (line.startsWith('/file ')) {
      const file = line.slice(6).trim();
      const content = fs.readFileSync(path.resolve(file));
      body = { kind: 'file', name: path.basename(file), size: content.length, content: content.toString('base64') };
      log(ME, `Надсилаю файл "${body.name}" (${body.size} байт)`);
    } else {
      body = { kind: 'chat', text: line };
    }
    const payload = encrypt(keys.clientKey, Buffer.from(JSON.stringify(body), 'utf8'));
    log(ME, `Надіслано зашифровано: ${short(payload.data)}`);
    send(socket, { type: 'data', payload });
  });
}

socket.on('error', (err) => log(ME, `Помилка з'єднання: ${err.message}. Чи запущено сервер?`));
socket.on('close', () => {
  log(ME, 'З\'єднання закрито');
  process.exit(0);
});
