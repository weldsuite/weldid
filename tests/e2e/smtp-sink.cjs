// Minimal SMTP sink for the WeldID smoke test: accepts every message and
// writes it to ./mail/<n>.eml. Plain SMTP on 127.0.0.1:2525, no TLS.
const net = require('net');
const fs = require('fs');
const path = require('path');

const dir = path.join(__dirname, 'mail');
fs.mkdirSync(dir, { recursive: true });
let counter = fs.readdirSync(dir).length;

net.createServer((socket) => {
  let inData = false;
  let buffer = '';
  let message = [];
  const reply = (line) => socket.write(line + '\r\n');
  reply('220 smoke-sink ESMTP');
  socket.on('data', (chunk) => {
    buffer += chunk.toString('utf8');
    let index;
    while ((index = buffer.indexOf('\r\n')) >= 0) {
      const line = buffer.slice(0, index);
      buffer = buffer.slice(index + 2);
      if (inData) {
        if (line === '.') {
          inData = false;
          counter += 1;
          fs.writeFileSync(path.join(dir, `${String(counter).padStart(4, '0')}.eml`), message.join('\r\n'));
          message = [];
          reply('250 OK queued');
        } else {
          message.push(line.startsWith('..') ? line.slice(1) : line);
        }
        continue;
      }
      const verb = line.slice(0, 4).toUpperCase();
      if (verb === 'EHLO') { reply('250-smoke-sink'); reply('250 8BITMIME'); }
      else if (verb === 'HELO') reply('250 smoke-sink');
      else if (verb === 'DATA') { inData = true; reply('354 End data with <CR><LF>.<CR><LF>'); }
      else if (verb === 'QUIT') { reply('221 Bye'); socket.end(); }
      else reply('250 OK');
    }
  });
  socket.on('error', () => {});
}).listen(2525, '127.0.0.1', () => console.log('smtp sink on 127.0.0.1:2525'));
