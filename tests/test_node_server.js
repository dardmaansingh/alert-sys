const http = require('http');
const { spawn } = require('child_process');

console.log('Starting next server...');
const nextBin = require.resolve('next/dist/bin/next');
const child = spawn(process.execPath, [nextBin, 'start', '-p', '3000', '-H', '127.0.0.1'], {
  cwd: process.cwd(),
  stdio: 'pipe'
});

child.stdout.on('data', (d) => process.stdout.write(d));
child.stderr.on('data', (d) => process.stderr.write(d));

function waitForServer(retries = 30) {
  return new Promise((resolve, reject) => {
    function tryConnect() {
      http.get('http://127.0.0.1:3000/api/status', (res) => {
        let body = '';
        res.on('data', c => body += c);
        res.on('end', () => resolve(JSON.parse(body)));
      }).on('error', (err) => {
        if (retries <= 0) return reject(err);
        retries--;
        setTimeout(tryConnect, 500);
      });
    }
    tryConnect();
  });
}

waitForServer().then(async (status) => {
  console.log('\n>>> Connected to Next.js server!');
  console.log('Status counts:', status.counts);
  console.log('E1:', status.engines.e1.name);
  console.log('E2:', status.engines.e2.name);
  console.log('E3:', status.engines.e3.name);
  console.log('E4:', status.engines.e4.name);
  
  // Post simulation
  const req = http.request('http://127.0.0.1:3000/api/simulate', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' }
  }, (res) => {
    let body = '';
    res.on('data', c => body += c);
    res.on('end', () => {
      console.log('\nSimulation result:', JSON.parse(body));
      child.kill();
      process.exit(0);
    });
  });
  req.write(JSON.stringify({ type: 'port_scan' }));
  req.end();
}).catch((err) => {
  console.error('\nServer failed to start:', err);
  child.kill();
  process.exit(1);
});
