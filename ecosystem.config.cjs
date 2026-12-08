const path = require('path');
require('dotenv').config({ path: path.join(__dirname, '.env') });

module.exports = {
  apps: [
    {
      name: "super-admin-panel",
      script: "src/server.js",
      cwd: __dirname,
      instances: 1,
      autorestart: true,
      watch: false,
      max_memory_restart: "200M",
      env: {
        NODE_ENV: process.env.NODE_ENV || "development",
        PORT: process.env.PORT || 5001,
        VAULT_ADDR: process.env.VAULT_ADDR || "http://127.0.0.1:8200",
        VAULT_TRANSIT_KEY: process.env.VAULT_TRANSIT_KEY || "tenant-master-key",
        VAULT_SKIP_VERIFY: process.env.VAULT_SKIP_VERIFY || "false",
        KMS_MODE: process.env.KMS_MODE || "vault",
        ESTIMATOR_NODE_URL: process.env.ESTIMATOR_NODE_URL || "http://localhost:5568",
        ESTIMATOR_BASE_URL: process.env.ESTIMATOR_BASE_URL || "https://gripestimator.com/vmgEstimatorStaging"
      },
      env_production: {
        NODE_ENV: "production",
        PORT: process.env.PORT || 5001,
        VAULT_ADDR: process.env.VAULT_ADDR || "https://127.0.0.1:8200",
        VAULT_TRANSIT_KEY: process.env.VAULT_TRANSIT_KEY || "tenant-master-key",
        VAULT_SKIP_VERIFY: process.env.VAULT_SKIP_VERIFY || "false",
        KMS_MODE: process.env.KMS_MODE || "vault",
        ESTIMATOR_BASE_URL: process.env.ESTIMATOR_BASE_URL || "https://gripestimator.com/vmgEstimatorStaging"
      }
    }
  ]
};
