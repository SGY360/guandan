#!/usr/bin/env node
/* ==================================================================
 * 掼蛋 · 联机中继服务器（可选）
 * ------------------------------------------------------------------
 * 作用：把同一房间号的消息原样转发给房间里的其他玩家。
 *       它不参与任何游戏判定——发牌、出牌、结算全部由房主浏览器负责，
 *       所以这里只有"收包 → 按房间号群发"两件事。
 *
 * 用法：
 *     node ws-server.js            # 默认 8080 端口
 *     node ws-server.js 9000       # 指定端口
 *
 * 然后在游戏的联机大厅里，把「服务器地址」填成：
 *     本机自测：  ws://127.0.0.1:8080
 *     局域网：    ws://<开服那台电脑的内网IP>:8080
 *     公网：      ws://<公网IP或域名>:8080   （需要自己做好端口映射）
 *
 * 零依赖：只用 Node 内置模块，自己实现了 RFC6455 的握手与帧编解码。
 * ================================================================== */

const http = require("http");
const crypto = require("crypto");
const os = require("os");

const PORT = Number(process.argv[2] || 8080);
const GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const MAX_PAYLOAD = 4 * 1024 * 1024;   // 单帧上限，防恶意大包

const clients = new Set();
let nextId = 1;

/* ---------------- HTTP：给个首页，方便确认服务活着 ---------------- */
const server = http.createServer((req, res) => {
  res.writeHead(200, { "Content-Type": "text/plain; charset=utf-8" });
  res.end(
    "掼蛋联机中继服务器运行中 ✔\n" +
    "在线客户端：" + clients.size + "\n" +
    "把 ws://<本机IP>:" + PORT + " 填到游戏大厅的「服务器地址」里即可。\n"
  );
});

/* ---------------- WebSocket 握手 ---------------- */
server.on("upgrade", (req, socket) => {
  const key = req.headers["sec-websocket-key"];
  if (!key || (req.headers.upgrade || "").toLowerCase() !== "websocket") {
    socket.destroy();
    return;
  }
  const accept = crypto.createHash("sha1").update(key + GUID).digest("base64");
  socket.write(
    "HTTP/1.1 101 Switching Protocols\r\n" +
    "Upgrade: websocket\r\n" +
    "Connection: Upgrade\r\n" +
    "Sec-WebSocket-Accept: " + accept + "\r\n\r\n"
  );
  socket.setNoDelay(true);

  const c = {
    id: nextId++,
    socket: socket,
    room: null,
    buf: Buffer.alloc(0),
    frag: Buffer.alloc(0),
    alive: true
  };
  clients.add(c);
  console.log("[+] #" + c.id + " 已连接（在线 " + clients.size + "）");

  socket.on("data", function (chunk) {
    c.buf = Buffer.concat([c.buf, chunk]);
    parseFrames(c);
  });
  socket.on("close", function () {
    clients.delete(c);
    c.alive = false;
    console.log("[-] #" + c.id + " 已断开（在线 " + clients.size + "）");
  });
  socket.on("error", function () {
    clients.delete(c);
    c.alive = false;
    try { socket.destroy(); } catch (e) { }
  });
});

/* ---------------- 帧解析 ---------------- */
function parseFrames(c) {
  for (;;) {
    const buf = c.buf;
    if (buf.length < 2) return;

    const b0 = buf[0];
    const b1 = buf[1];
    const fin = (b0 & 0x80) !== 0;
    const opcode = b0 & 0x0f;
    const masked = (b1 & 0x80) !== 0;
    let len = b1 & 0x7f;
    let off = 2;

    if (len === 126) {
      if (buf.length < 4) return;
      len = buf.readUInt16BE(2);
      off = 4;
    } else if (len === 127) {
      if (buf.length < 10) return;
      len = Number(buf.readBigUInt64BE(2));
      off = 10;
    }
    if (len > MAX_PAYLOAD) { c.socket.destroy(); return; }

    let mask = null;
    if (masked) {
      if (buf.length < off + 4 + len) return;
      mask = buf.subarray(off, off + 4);
      off += 4;
    } else if (buf.length < off + len) {
      return;
    }

    const payload = Buffer.from(buf.subarray(off, off + len));
    if (mask) {
      for (let i = 0; i < payload.length; i++) payload[i] ^= mask[i & 3];
    }
    c.buf = buf.subarray(off + len);

    if (!handleFrame(c, fin, opcode, payload)) return;
  }
}

function handleFrame(c, fin, opcode, payload) {
  if (opcode === 0x8) {                       // close
    safeWrite(c, encodeFrame(0x8, Buffer.alloc(0)));
    try { c.socket.end(); } catch (e) { }
    return false;
  }
  if (opcode === 0x9) {                       // ping → pong
    safeWrite(c, encodeFrame(0xA, payload));
    return true;
  }
  if (opcode === 0xA) return true;            // pong

  if (opcode === 0x1) {                       // text（可能分片）
    c.frag = Buffer.alloc(0);
    c.frag = Buffer.concat([c.frag, payload]);
  } else if (opcode === 0x0) {                // continuation
    c.frag = Buffer.concat([c.frag, payload]);
  } else {
    return true;                              // 二进制帧忽略
  }

  if (!fin) return true;
  const text = c.frag.toString("utf8");
  c.frag = Buffer.alloc(0);
  relay(c, text);
  return true;
}

/* ---------------- 按房间号转发 ---------------- */
function relay(from, text) {
  let msg;
  try { msg = JSON.parse(text); } catch (e) { return; }
  if (!msg || typeof msg.room !== "string" || !msg.room) return;

  if (from.room !== msg.room) {
    from.room = msg.room;
    console.log("  #" + from.id + " 进入房间 " + msg.room);
  }

  const frame = encodeFrame(0x1, Buffer.from(text, "utf8"));
  let n = 0;
  clients.forEach(function (to) {
    if (to === from || !to.alive) return;
    if (to.room !== msg.room) return;         // 只发给同房间的人
    if (safeWrite(to, frame)) n++;
  });
  if (msg.t !== "action" && msg.t !== "state") {
    console.log("  #" + from.id + " → 房间 " + msg.room + " 的 " + n + " 人：" + (msg.t || "?"));
  }
}

function safeWrite(c, frame) {
  try { c.socket.write(frame); return true; }
  catch (e) { c.alive = false; clients.delete(c); return false; }
}

/* ---------------- 帧编码（服务端发出的帧不加掩码） ---------------- */
function encodeFrame(opcode, payload) {
  const len = payload.length;
  let head;
  if (len < 126) {
    head = Buffer.alloc(2);
    head[1] = len;
  } else if (len < 65536) {
    head = Buffer.alloc(4);
    head[1] = 126;
    head.writeUInt16BE(len, 2);
  } else {
    head = Buffer.alloc(10);
    head[1] = 127;
    head.writeBigUInt64BE(BigInt(len), 2);
  }
  head[0] = 0x80 | opcode;
  return Buffer.concat([head, payload]);
}

/* ---------------- 心跳：清掉假死连接 ---------------- */
setInterval(function () {
  const ping = encodeFrame(0x9, Buffer.alloc(0));
  clients.forEach(function (c) { safeWrite(c, ping); });
}, 30000).unref();

/* ---------------- 启动 ---------------- */
server.listen(PORT, function () {
  const ips = [];
  const nets = os.networkInterfaces();
  Object.keys(nets).forEach(function (name) {
    nets[name].forEach(function (it) {
      if (it.family === "IPv4" && !it.internal) ips.push(it.address);
    });
  });
  console.log("");
  console.log("  掼蛋联机中继服务器已启动");
  console.log("  ─────────────────────────────");
  console.log("  本机：    ws://127.0.0.1:" + PORT);
  ips.forEach(function (ip) {
    console.log("  局域网：  ws://" + ip + ":" + PORT);
  });
  console.log("");
  console.log("  把上面任一地址填进游戏大厅的「服务器地址」框，");
  console.log("  房主点「创建房间」，其他人用房间号加入即可。");
  console.log("  按 Ctrl+C 停止。");
  console.log("");
});
