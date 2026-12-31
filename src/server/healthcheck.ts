import { readFileSync } from 'node:fs';
import * as http from 'node:http';
import * as https from 'node:https';

const port = Number(process.env.PORT || 4680);
const tlsCertFile = process.env.TLS_CERT_FILE?.trim();
const tlsKeyFile = process.env.TLS_KEY_FILE?.trim();
const tlsCaFile = process.env.TLS_CA_FILE?.trim();
const tlsRequireClientCert = process.env.TLS_REQUIRE_CLIENT_CERT?.trim().toLowerCase() === 'true';
const clientCertFile = process.env.TLS_HEALTHCHECK_CERT_FILE?.trim() || tlsCertFile;
const clientKeyFile = process.env.TLS_HEALTHCHECK_KEY_FILE?.trim() || tlsKeyFile;
const servername = process.env.TLS_HEALTHCHECK_SERVERNAME?.trim() || 'localhost';

const useHttps = Boolean(tlsCertFile && tlsKeyFile);

const req = useHttps
  ? https.request(
      {
        host: '127.0.0.1',
        port,
        path: '/healthz',
        method: 'GET',
        timeout: 4000,
        servername,
        ca: readFileSync(tlsCaFile || tlsCertFile!),
        ...(tlsRequireClientCert && clientCertFile && clientKeyFile
          ? { cert: readFileSync(clientCertFile), key: readFileSync(clientKeyFile) }
          : {}),
        rejectUnauthorized: true,
        minVersion: 'TLSv1.2',
      },
      (res) => {
        res.resume();
        process.exit(res.statusCode && res.statusCode >= 200 && res.statusCode < 300 ? 0 : 1);
      },
    )
  : http.request(
      {
        host: '127.0.0.1',
        port,
        path: '/healthz',
        method: 'GET',
        timeout: 4000,
      },
      (res) => {
        res.resume();
        process.exit(res.statusCode && res.statusCode >= 200 && res.statusCode < 300 ? 0 : 1);
      },
    );

req.on('timeout', () => {
  req.destroy();
  process.exit(1);
});
req.on('error', () => {
  process.exit(1);
});
req.end();
