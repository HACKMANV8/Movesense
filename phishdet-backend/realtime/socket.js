// realtime/socket.js
const { Server } = require('socket.io');
const threatIntel = require('../services/threatIntel');

function initSocket(server) {
  const io = new Server(server, {
    cors: { origin: true }
  });

  io.on('connection', (socket) => {
    console.log('socket connected', socket.id);

    // send recent threats on connect
    // build small payload
    const snapshot = [];
    for (const [url, meta] of threatIntel.feedCache?.urls || []) {
      snapshot.push({ url, source: meta.source, firstSeen: meta.firstSeen });
      if (snapshot.length >= 200) break;
    }
    socket.emit('threats:init', snapshot);

    socket.on('subscribe:map', (data) => {
      // client can send area of interest in data { bbox: [...] } — ignored in this simple example
    });

    socket.on('disconnect', () => {
      console.log('socket disconnected', socket.id);
    });
  });

  // start pollers, pass broadcaster
  threatIntel.startPollers((event, payload) => io.emit(event, payload));
}

module.exports = { initSocket };
