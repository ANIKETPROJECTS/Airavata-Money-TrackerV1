import { Terminal } from '@xterm/xterm';
import { FitAddon } from '@xterm/addon-fit';
import '@xterm/xterm/css/xterm.css';

window.createDeploymentXterm = function(host, socketUrl, handlers = {}) {
  const terminal = new Terminal({
    allowProposedApi: false,
    convertEol: true,
    cursorBlink: true,
    fontFamily: 'ui-monospace, SFMono-Regular, Consolas, monospace',
    fontSize: 13,
    scrollback: 5_000,
    theme: {
      background: '#0b1220',
      foreground: '#d9e4f2',
      cursor: '#f7cc00',
      selectionBackground: '#27466d'
    }
  });
  const fitAddon = new FitAddon();
  terminal.loadAddon(fitAddon);
  terminal.open(host);

  const socket = new WebSocket(socketUrl);
  socket.addEventListener('open', () => {
    requestAnimationFrame(() => {
      fitAddon.fit();
      socket.send(JSON.stringify({ type: 'resize', cols: terminal.cols, rows: terminal.rows }));
      terminal.focus();
      handlers.open?.();
    });
  });
  socket.addEventListener('message', event => {
    try {
      const message = JSON.parse(String(event.data));
      if (message.type === 'output') terminal.write(message.text || '');
      else if (message.type === 'status') terminal.writeln(`\r\n[${message.text || 'Terminal connected'}]\r\n`);
      else if (message.type === 'closed') {
        terminal.writeln(`\r\n[${message.text || 'Terminal disconnected'}]\r\n`);
        handlers.close?.(message.text || 'Terminal disconnected.');
      }
    } catch {
      terminal.writeln('\r\n[Could not read terminal output]\r\n');
    }
  });
  socket.addEventListener('error', () => handlers.error?.('The terminal connection failed.'));
  socket.addEventListener('close', () => handlers.close?.('Terminal connection closed.'));

  terminal.onData(data => {
    if (socket.readyState === WebSocket.OPEN) {
      socket.send(JSON.stringify({ type: 'input', data }));
    }
  });
  terminal.onResize(({ cols, rows }) => {
    if (socket.readyState === WebSocket.OPEN) socket.send(JSON.stringify({ type: 'resize', cols, rows }));
  });
  const observer = new ResizeObserver(() => {
    try { fitAddon.fit(); } catch {}
  });
  observer.observe(host);

  host.addEventListener('click', () => terminal.focus());
  return {
    terminal,
    socket,
    fitAddon,
    focus: () => terminal.focus(),
    fit: () => { try { fitAddon.fit(); } catch {} },
    dispose: () => {
      observer.disconnect();
      try { socket.close(); } catch {}
      terminal.dispose();
    }
  };
};
