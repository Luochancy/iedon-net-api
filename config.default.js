/*
*******************************************************************
config.default.js

Copyright (C) 2024 iEdon
Copyright (C) 2026 Luochancy

This file is part of a project derived from iedon-net-api.
Modified by Luochancy on 2026-06.

Licensed under the GNU General Public License v3.0.
See the LICENSE file in the project root for details.
*******************************************************************
*/
/**
 * ===========================
 *        PEERHUB-API       
 *        Configutation       
 * ===========================
 */

export default {
  listen: {
    type: 'unix', // 'tcp' or 'unix'
    hostname: 'localhost',
    port: 3000,
    path: '/var/run/peerapi.sock'
  },

  loggerSettings: {
    provider: 'log4js',
    log4js: {
      appenders: {
        stdout: {
          type: 'stdout'
        },
        app: {
          type: 'file',
          filename: './logs/app/app.log',
          compress: true,
          backups: 7,
          maxLogSize: 10485760,
          keepFileExt: true
        },
        mail: {
          type: 'file',
          filename: './logs/mail/mail.log',
          compress: true,
          backups: 7,
          maxLogSize: 10485760,
          keepFileExt: true
        },
        whois: {
          type: 'file',
          filename: './logs/whois/whois.log',
          compress: true,
          backups: 7,
          maxLogSize: 10485760,
          keepFileExt: true
        },
        fetch: {
          type: 'file',
          filename: './logs/fetch/fetch.log',
          compress: true,
          backups: 7,
          maxLogSize: 10485760,
          keepFileExt: true
        },
        auth: {
          type: 'file',
          filename: './logs/auth/auth.log',
          compress: true,
          backups: 7,
          maxLogSize: 10485760,
          keepFileExt: true
        },
      },
      categories: {
        default: {
          level: 'info',
          appenders: ['stdout']
        },
        app: {
          level: 'info',
          appenders: ['app']
        },
        database: {
          level: 'debug',
          appenders: ['stdout']
        },
        mail: {
          level: 'info',
          appenders: ['mail']
        },
        whois: {
          level: 'info',
          appenders: ['whois']
        },
        fetch: {
          level: 'info',
          appenders: ['fetch']
        },
        auth: {
          level: 'debug',
          appenders: ['auth']
        },
      }
    }
  },

  authHandler: {
    stateSignSecret: '__DEMO__STATE_SIGN_SECRET__',
    stateSignOptions: {
      algorithm: 'HS256',
      expiresIn: '10m'    // where sign-in state(via mail, pgp) expires
    },
    agentApiKey: '__DEMO__AGENT_API_TOKEN__', // PeerAPIConfig.secret in agent
    sshKeygenPath: '/usr/bin/ssh-keygen', // path to ssh-keygen for SSH signature verification
  },

  dbSettings: {
    dialect: 'mysql', /* sqlite */
    storage: '', /* for sqlite */
    host: 'localhost',
    port: 3306,
    user: '',
    password: '',
    database: 'peerhub-api',
    pool: {
      max: 5,
      min: 1,
      idle: 10000
    },
    logging: true,
    alter: false,        // set to true to alter database schema on startup
    dialectOptions: {}
  },

  redisSettings: {
    driver: {
      host: 'localhost',
      port: 6379,
      username: "default", // needs Redis >= 6
      password: '',
      db: 0,
      keyPrefix: 'peerapi:',
      maxRetriesPerRequest: 1,
      enableOfflineQueue: false
    }
  },

  mailSettings: {
    enableLoginByMail: false,
    provider: 'default',    // change to nodemailer to use smtp and fill configuration section bellow
    senderEmailAddress: 'dn42@localhost.localdomain',
    logging: true,
    limit: {
      maxEmailsPerDay: 500,
      maxEmailsPerHour: 100,
      maxEmailsPerMinute: 10
    },
    templateFile: './emailTemplate.html', // path to email template file
    nodemailer: {
      host: 'smtp.localhost.localdomain',
      port: 465,
      secure: true,
      auth: {
        user: '',
        pass: ''
      }
    },
  },

  whoisSettings: {
    provider: 'default',    // default provider is using whois package and takes whois configuration section bellow
    logging: true,
    whois: {
      server: 'whois.dn42',        // this can be a string ("host:port") or an object with host and port as its keys; leaving it empty makes lookup rely on servers.json
      follow: 2,         // number of times to follow redirects
      timeout: 10000,         // socket timeout, excluding this doesn't override any default timeout value
      verbose: false,     // setting this to true returns an array of responses from all servers
      bind: null,         // bind the socket to a local IP address
      // proxy: {            // (optional) SOCKS Proxy
      //     host: "",
      //     port: 0,
      //     type: 5         // or 4
      // }
    },
  },

  fetchSettings: {
    provider: 'default',    // default provider is using urllib package and takes fetch configuration section bellow
    logging: true,
    fetch: {
      options: {
        timeout: 10000,
        cache: 'no-cache',
        headers: {
          'User-Agent': 'LuocyNet-PeerHub-API'
        },
      }
    },
  },

  openAuthSettings: {
    providers: [ 'kioubit', 'oidc' ],
    kioubit: {
      myDomain: 'dn42.luocynet.com',
      notAllowed: [ 4242422189 ],
      publicKey: './kioubitAuth.pem'
    },
    oidc: {
      discoveryUrl: 'https://auth.iedon.net/.well-known/openid-configuration',
      clientId: '',
      clientSecret: '',
      redirectUri: 'https://dn42.luocynet.com/openAuth?type=oidc',
      scope: 'openid profile email dn42',
      issuer: 'https://auth.iedon.net',
    },
  },

  tokenSettings: {
    provider: 'default',    // default provider is using jsonwebtoken package and takes jwt configuration section bellow
    logging: true,
    jwt: {
      secret: '__DEMO_SECRET_PEERHUB_API__',
      options: {
        algorithm: 'HS256',
        expiresIn: '5m'
      }
    },
  },

  metricSettings: {
    maxRecordsToKeep: 288, // 288 records = 24 hours with 5 minutes interval
    redisLockTimeoutMs: 10000, // 10 seconds
    exporter: {
      scannerBatchSize: 200, // number of keys to scan in one batch when exporting metrics
      allowedBasicAuthUsers: [ // Recommended HTTPS endpoint
        {
          username: 'admin',
          password: 'admin'
        }
      ]
    }
  },

  probeServerSettings: {
    enabled: true,
    sessionHealthyTimeoutSec: 300, // 5min, if no data received in this time, session is considered unhealthy
    bindUdpPort: 2189,
    bindAddress4: '0.0.0.0',
    bindAddress6: '::',
    encryptionKey: '___DEMO__PROBE_32_PACKET__KEY___',
    expectedBanner: 'LuocyNet PeerHub Peering Prober',
    maxPacketLength: 512,
    timestampToleranceSec: 120, // Anti replay tolerance for packet timestamp
  },

  agentUpdateSettings: {
    enabled: true,
    githubRepo: 'Luochancy/peerapi-agent',
    githubToken: '', // Optional GitHub PAT to raise API rate limits (60/hr -> 5000/hr)
    checkIntervalSec: 1800, // Cache latest GitHub release metadata in Redis (seconds)
    defaultDownloadMode: 'direct', // 'direct' (agent downloads from GitHub) or 'relay' (API proxies binary to agent)
    downloadProxyPrefix: '', // Optional mirror prefix for direct mode (host must also be in agent update.allowedHosts)
    maxBinarySizeBytes: 128 * 1024 * 1024, // 128 MiB limit for relay downloads
  },

  // Configure CORS, preflight headers and custom headers here
  preflightHeaders: {
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
    'Access-Control-Max-Age': '86400'
  },

  corsHeaders: {
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Headers': 'X-PeerAPI-Version, Content-Type, Authorization'
  },

  customHeaders: {
    'X-Powered-By': 'PHP/8.4.11'
  }
}
