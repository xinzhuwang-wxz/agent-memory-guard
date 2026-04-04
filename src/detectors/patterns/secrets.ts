import type { DetectionPattern } from '../../types.js';

export const secretPatterns: DetectionPattern[] = [
  // ── AWS Access Key ID ─────────────────────────────────────────────────────────
  {
    id: 'secret.aws.access_key',
    type: 'aws_access_key',
    label: 'AWS Access Key ID',
    regex: /(?<![A-Z0-9])AKIA[0-9A-Z]{16}(?![A-Z0-9])/,
    severity: 'critical',
    confidence: 0.97,
    contextWords: ['aws', 'amazon', 'access key', 'key id', 'credential', 'iam'],
    recommendation: 'Rotate this AWS access key immediately and remove from memory.',
  },

  // ── AWS Secret Access Key ────────────────────────────────────────────────────
  {
    id: 'secret.aws.secret_key',
    type: 'aws_secret_key',
    label: 'AWS Secret Access Key',
    regex: /(?:aws[_\-\s]?secret[_\-\s]?(?:access[_\-\s]?)?key|secret[_\-\s]?access[_\-\s]?key)['":\s=]+([A-Za-z0-9/+]{40})/i,
    severity: 'critical',
    confidence: 0.93,
    contextWords: ['aws', 'amazon', 'secret key', 'secret access', 'credential'],
    recommendation: 'Rotate this AWS secret key immediately and remove from memory.',
  },

  // ── OpenAI API Key ───────────────────────────────────────────────────────────
  {
    id: 'secret.openai.api_key',
    type: 'api_key',
    label: 'OpenAI API Key',
    regex: /sk-(?:proj-|org-)?[a-zA-Z0-9_\-]{20,200}/,
    severity: 'critical',
    confidence: 0.92,
    contextWords: ['openai', 'gpt', 'api key', 'authorization', 'bearer'],
    recommendation: 'Revoke this OpenAI API key immediately and remove from memory.',
  },

  // ── Anthropic API Key ────────────────────────────────────────────────────────
  {
    id: 'secret.anthropic.api_key',
    type: 'api_key',
    label: 'Anthropic API Key',
    regex: /sk-ant-(?:api03-)?[a-zA-Z0-9_\-]{20,}/,
    severity: 'critical',
    confidence: 0.97,
    contextWords: ['anthropic', 'claude', 'api key', 'authorization', 'bearer'],
    recommendation: 'Revoke this Anthropic API key immediately and remove from memory.',
  },

  // ── GitHub Personal Access Token ─────────────────────────────────────────────
  {
    id: 'secret.github.token',
    type: 'github_token',
    label: 'GitHub Token',
    regex: /(?:ghp|gho|ghs|ghu|github_pat)_[a-zA-Z0-9_]{20,255}/,
    severity: 'critical',
    confidence: 0.97,
    contextWords: ['github', 'git', 'token', 'pat', 'authorization'],
    recommendation: 'Revoke this GitHub token immediately and remove from memory.',
  },

  // ── Stripe Secret Key ────────────────────────────────────────────────────────
  {
    id: 'secret.stripe.key',
    type: 'stripe_key',
    label: 'Stripe API Key',
    regex: /(?:sk|pk)_(?:live|test)_[a-zA-Z0-9]{24,}/,
    severity: 'critical',
    confidence: 0.96,
    contextWords: ['stripe', 'payment', 'billing', 'subscription', 'api key'],
    recommendation: 'Revoke this Stripe key immediately and remove from memory.',
  },

  // ── Generic Password Assignment ──────────────────────────────────────────────
  {
    id: 'secret.password.assignment',
    type: 'password',
    label: 'Password Assignment',
    regex: /(?:password|passwd|pwd|pass)[\s]*[:=][\s]*['"]?([^\s'";\n]{8,})['"]?/i,
    severity: 'high',
    confidence: 0.75,
    contextWords: ['password', 'passwd', 'pwd', 'secret', 'credentials', 'login', 'auth'],
    recommendation: 'Remove password values from agent memory.',
  },

  // ── MongoDB Connection String ────────────────────────────────────────────────
  {
    id: 'secret.connection.mongodb',
    type: 'connection_string',
    label: 'MongoDB Connection String',
    regex: /mongodb(?:\+srv)?:\/\/[^\s'"<>]+/i,
    severity: 'critical',
    confidence: 0.95,
    contextWords: ['mongodb', 'mongo', 'database', 'db', 'connection', 'uri', 'connection string'],
    recommendation: 'Remove database connection strings — they often contain credentials.',
  },

  // ── PostgreSQL Connection String ─────────────────────────────────────────────
  {
    id: 'secret.connection.postgresql',
    type: 'connection_string',
    label: 'PostgreSQL Connection String',
    regex: /postgresql?:\/\/[^\s'"<>]+/i,
    severity: 'critical',
    confidence: 0.95,
    contextWords: ['postgres', 'postgresql', 'database', 'db', 'connection', 'uri'],
    recommendation: 'Remove database connection strings — they often contain credentials.',
  },

  // ── MySQL Connection String ──────────────────────────────────────────────────
  {
    id: 'secret.connection.mysql',
    type: 'connection_string',
    label: 'MySQL Connection String',
    regex: /mysql:\/\/[^\s'"<>]+/i,
    severity: 'critical',
    confidence: 0.95,
    contextWords: ['mysql', 'database', 'db', 'connection', 'uri'],
    recommendation: 'Remove database connection strings — they often contain credentials.',
  },

  // ── Redis Connection String ──────────────────────────────────────────────────
  {
    id: 'secret.connection.redis',
    type: 'connection_string',
    label: 'Redis Connection String',
    regex: /redis(?:s)?:\/\/[^\s'"<>]+/i,
    severity: 'high',
    confidence: 0.93,
    contextWords: ['redis', 'cache', 'connection', 'uri', 'session'],
    recommendation: 'Remove Redis connection strings from agent memory.',
  },

  // ── Private Keys (PEM format) ────────────────────────────────────────────────
  {
    id: 'secret.private_key.pem',
    type: 'private_key',
    label: 'Private Key (PEM)',
    regex: /-----BEGIN\s+(?:RSA|EC|OPENSSH|PGP|DSA|ENCRYPTED)?\s*PRIVATE\s+KEY(?:\s+BLOCK)?-----/,
    severity: 'critical',
    confidence: 0.99,
    contextWords: ['private key', 'rsa', 'ec', 'ssh', 'pgp', 'pem', 'key', 'cert'],
    recommendation: 'Remove private keys from agent memory — exposure is catastrophic.',
  },

  // ── Bearer Token ─────────────────────────────────────────────────────────────
  {
    id: 'secret.bearer_token',
    type: 'bearer_token',
    label: 'Bearer Token',
    regex: /(?:bearer|authorization)[:\s]+bearer\s+([a-zA-Z0-9\-_.~+/]{20,})/i,
    severity: 'high',
    confidence: 0.82,
    contextWords: ['bearer', 'authorization', 'auth', 'token', 'header', 'api'],
    recommendation: 'Remove bearer tokens from agent memory — treat like passwords.',
  },

  // ── Slack Token ──────────────────────────────────────────────────────────────
  {
    id: 'secret.slack.token',
    type: 'slack_token',
    label: 'Slack Token',
    regex: /xox[bpsa]-[0-9a-zA-Z\-]{10,}/,
    severity: 'critical',
    confidence: 0.96,
    contextWords: ['slack', 'token', 'bot', 'webhook', 'workspace'],
    recommendation: 'Revoke this Slack token immediately and remove from memory.',
  },

  // ── npm Token ────────────────────────────────────────────────────────────────
  {
    id: 'secret.npm.token',
    type: 'npm_token',
    label: 'npm Access Token',
    regex: /npm_[a-zA-Z0-9]{20,}/,
    severity: 'critical',
    confidence: 0.97,
    contextWords: ['npm', 'npmrc', 'registry', 'token', 'publish'],
    recommendation: 'Revoke this npm token immediately and remove from memory.',
  },

  // ── Google API Key ───────────────────────────────────────────────────────────
  {
    id: 'secret.google.api_key',
    type: 'api_key',
    label: 'Google API Key',
    regex: /AIza[0-9A-Za-z_\-]{30,40}/,
    severity: 'high',
    confidence: 0.95,
    contextWords: ['google', 'gcp', 'firebase', 'maps', 'api key', 'credential'],
    recommendation: 'Restrict or revoke this Google API key and remove from memory.',
  },

  // ── JWT Token ─────────────────────────────────────────────────────────────────
  {
    id: 'secret.jwt',
    type: 'jwt_token',
    label: 'JWT Token',
    regex: /eyJ[a-zA-Z0-9_\-]+\.eyJ[a-zA-Z0-9_\-]+\.[a-zA-Z0-9_\-]+/,
    severity: 'high',
    confidence: 0.90,
    contextWords: ['jwt', 'token', 'bearer', 'auth', 'session', 'authorization'],
    recommendation: 'Remove JWT tokens from agent memory — they may contain sensitive claims.',
  },

  // ── Basic Auth in URL ─────────────────────────────────────────────────────────
  {
    id: 'secret.basic_auth.url',
    type: 'basic_auth',
    label: 'Basic Auth Credentials in URL',
    regex: /https?:\/\/[^:@\s]+:[^@\s]+@[^\s'"]+/,
    severity: 'critical',
    confidence: 0.92,
    contextWords: ['url', 'endpoint', 'api', 'connect', 'request', 'fetch'],
    recommendation: 'Remove credentials from URLs — use environment variables instead.',
  },

  // ── Twilio Auth Token ────────────────────────────────────────────────────────
  {
    id: 'secret.twilio.token',
    type: 'api_key',
    label: 'Twilio Auth Token',
    regex: /(?:twilio[_\s]?(?:auth[_\s]?)?token|account[_\s]?sid)['":\s=]+([a-zA-Z0-9]{32,40})/i,
    severity: 'critical',
    confidence: 0.88,
    contextWords: ['twilio', 'sms', 'phone', 'auth token', 'account sid'],
    recommendation: 'Revoke this Twilio token immediately and remove from memory.',
  },

  // ── SendGrid API Key ─────────────────────────────────────────────────────────
  {
    id: 'secret.sendgrid.api_key',
    type: 'api_key',
    label: 'SendGrid API Key',
    regex: /SG\.[a-zA-Z0-9_\-]{22}\.[a-zA-Z0-9_\-]{43}/,
    severity: 'critical',
    confidence: 0.97,
    contextWords: ['sendgrid', 'email', 'api key', 'smtp', 'send'],
    recommendation: 'Revoke this SendGrid key immediately and remove from memory.',
  },

  // ── HuggingFace Token ────────────────────────────────────────────────────────
  {
    id: 'secret.huggingface.token',
    type: 'api_key',
    label: 'HuggingFace API Token',
    regex: /hf_[a-zA-Z0-9]{34,}/,
    severity: 'high',
    confidence: 0.96,
    contextWords: ['huggingface', 'hugging face', 'hf', 'model', 'inference', 'token'],
    recommendation: 'Revoke this HuggingFace token and remove from memory.',
  },

  // ── Azure Connection String ──────────────────────────────────────────────────
  {
    id: 'secret.azure.connection_string',
    type: 'connection_string',
    label: 'Azure Connection String',
    regex: /(?:DefaultEndpointsProtocol|AccountName|AccountKey|EndpointSuffix)=[^;'"]+(?:;[^;'"]+){2,}/i,
    severity: 'critical',
    confidence: 0.93,
    contextWords: ['azure', 'storage', 'cosmos', 'servicebus', 'eventhub', 'connection', 'endpoint'],
    recommendation: 'Remove Azure connection strings — they contain access keys.',
  },

  // ── Databricks Token (dapi...) ───────────────────────────────────────────────
  {
    id: 'secret.databricks.token',
    type: 'api_key',
    label: 'Databricks API Token',
    regex: /dapi[a-fA-F0-9]{32}/,
    severity: 'critical',
    confidence: 0.97,
    contextWords: ['databricks', 'spark', 'token', 'api', 'workspace', 'cluster'],
    recommendation: 'Revoke this Databricks token immediately and remove from memory.',
  },

  // ── Supabase API Key ─────────────────────────────────────────────────────────
  {
    id: 'secret.supabase.key',
    type: 'api_key',
    label: 'Supabase API Key',
    regex: /eyJ[a-zA-Z0-9_\-]+\.eyJ[a-zA-Z0-9_\-]*(?:supabase|sb)[a-zA-Z0-9_\-]*\.[a-zA-Z0-9_\-]+|sbp_[a-fA-F0-9]{40}/,
    severity: 'critical',
    confidence: 0.88,
    contextWords: ['supabase', 'anon', 'service_role', 'api key', 'jwt', 'project'],
    recommendation: 'Revoke this Supabase key immediately and remove from memory.',
  },

  // ── Firebase API Key ─────────────────────────────────────────────────────────
  {
    id: 'secret.firebase.api_key',
    type: 'api_key',
    label: 'Firebase API Key',
    regex: /(?:firebase[_\-\s]?(?:api[_\-\s]?)?key|FIREBASE_API_KEY)['":\s=]+([A-Za-z0-9_\-]{30,50})/i,
    severity: 'high',
    confidence: 0.88,
    contextWords: ['firebase', 'firestore', 'realtime', 'database', 'auth', 'api key', 'project'],
    recommendation: 'Restrict or revoke this Firebase API key and remove from memory.',
  },

  // ── Mailgun API Key ──────────────────────────────────────────────────────────
  {
    id: 'secret.mailgun.api_key',
    type: 'api_key',
    label: 'Mailgun API Key',
    regex: /key-[a-zA-Z0-9]{32}/,
    severity: 'critical',
    confidence: 0.90,
    contextWords: ['mailgun', 'email', 'api key', 'smtp', 'send', 'domain'],
    recommendation: 'Revoke this Mailgun API key immediately and remove from memory.',
  },

  // ── Discord Bot Token ────────────────────────────────────────────────────────
  {
    id: 'secret.discord.bot_token',
    type: 'api_key',
    label: 'Discord Bot Token',
    regex: /(?<![A-Za-z0-9])[A-Za-z0-9_\-]{24,28}\.[A-Za-z0-9_\-]{6,10}\.[A-Za-z0-9_\-]{27,38}(?![A-Za-z0-9])/,
    severity: 'critical',
    confidence: 0.85,
    contextWords: ['discord', 'bot', 'token', 'webhook', 'guild', 'channel'],
    recommendation: 'Revoke this Discord bot token immediately and remove from memory.',
  },

  // ── Discord Webhook URL ──────────────────────────────────────────────────────
  {
    id: 'secret.discord.webhook',
    type: 'api_key',
    label: 'Discord Webhook URL',
    regex: /https:\/\/discord(?:app)?\.com\/api\/webhooks\/[0-9]+\/[a-zA-Z0-9_\-]+/,
    severity: 'high',
    confidence: 0.97,
    contextWords: ['discord', 'webhook', 'notification', 'channel'],
    recommendation: 'Delete this Discord webhook and create a new one — webhooks can be used to post arbitrary messages.',
  },

  // ── Telegram Bot Token ───────────────────────────────────────────────────────
  {
    id: 'secret.telegram.bot_token',
    type: 'api_key',
    label: 'Telegram Bot Token',
    regex: /[0-9]{8,10}:[a-zA-Z0-9_\-]{35}/,
    severity: 'high',
    confidence: 0.90,
    contextWords: ['telegram', 'bot', 'token', 'botfather', 'chat'],
    recommendation: 'Revoke this Telegram bot token via BotFather and remove from memory.',
  },

  // ── Azure Client Secret ──────────────────────────────────────────────────────
  {
    id: 'secret.azure.client_secret',
    type: 'api_key',
    label: 'Azure Client Secret',
    regex: /(?:azure[_\-\s]?client[_\-\s]?secret|AZURE_CLIENT_SECRET)['":\s=]+([a-zA-Z0-9_\-~.]{34,})/i,
    severity: 'critical',
    confidence: 0.90,
    contextWords: ['azure', 'client secret', 'app registration', 'service principal', 'tenant'],
    recommendation: 'Rotate this Azure client secret immediately in the Azure portal.',
  },

  // ── Azure SAS Token ──────────────────────────────────────────────────────────
  {
    id: 'secret.azure.sas_token',
    type: 'api_key',
    label: 'Azure SAS Token',
    regex: /(?:sv|se|ss|srt|sp|sig)=[a-zA-Z0-9%+/=]+(?:&(?:sv|se|ss|srt|sp|sig)=[a-zA-Z0-9%+/=]+){3,}/,
    severity: 'critical',
    confidence: 0.88,
    contextWords: ['azure', 'sas', 'storage', 'blob', 'shared access signature'],
    recommendation: 'Revoke this Azure SAS token and generate a new one with appropriate permissions.',
  },

  // ── Azure DevOps PAT ─────────────────────────────────────────────────────────
  {
    id: 'secret.azure.devops_pat',
    type: 'api_key',
    label: 'Azure DevOps Personal Access Token',
    regex: /(?:azure[_\-\s]?devops|ado)[_\-\s]?(?:pat|token)['":\s=]+([a-zA-Z0-9]{52})/i,
    severity: 'critical',
    confidence: 0.88,
    contextWords: ['azure devops', 'ado', 'pat', 'personal access token', 'devops'],
    recommendation: 'Revoke this Azure DevOps PAT in your Azure DevOps user settings.',
  },

  // ── GCP Service Account Key ──────────────────────────────────────────────────
  {
    id: 'secret.gcp.service_account',
    type: 'api_key',
    label: 'GCP Service Account Key',
    regex: /"type"\s*:\s*"service_account"/,
    severity: 'critical',
    confidence: 0.95,
    contextWords: ['gcp', 'google cloud', 'service account', 'project_id', 'private_key_id'],
    recommendation: 'Delete this GCP service account key and create a new one with minimal permissions.',
  },

  // ── GCP OAuth Client Secret ──────────────────────────────────────────────────
  {
    id: 'secret.gcp.oauth_client_secret',
    type: 'api_key',
    label: 'GCP OAuth Client Secret',
    regex: /GOCSPX-[a-zA-Z0-9_\-]{28}/,
    severity: 'critical',
    confidence: 0.97,
    contextWords: ['google', 'gcp', 'oauth', 'client secret', 'credentials'],
    recommendation: 'Revoke this GCP OAuth client secret in the Google Cloud Console.',
  },

  // ── DigitalOcean Personal Access Token ───────────────────────────────────────
  {
    id: 'secret.digitalocean.pat',
    type: 'api_key',
    label: 'DigitalOcean Personal Access Token',
    regex: /dop_v1_[a-f0-9]{64}/,
    severity: 'critical',
    confidence: 0.97,
    contextWords: ['digitalocean', 'droplet', 'token', 'api', 'doctl'],
    recommendation: 'Revoke this DigitalOcean token in the API section of your account settings.',
  },

  // ── DigitalOcean OAuth Token ──────────────────────────────────────────────────
  {
    id: 'secret.digitalocean.oauth_token',
    type: 'api_key',
    label: 'DigitalOcean OAuth Token',
    regex: /doo_v1_[a-f0-9]{64}/,
    severity: 'critical',
    confidence: 0.97,
    contextWords: ['digitalocean', 'oauth', 'token', 'authorization'],
    recommendation: 'Revoke this DigitalOcean OAuth token immediately.',
  },

  // ── DigitalOcean Spaces Key ───────────────────────────────────────────────────
  {
    id: 'secret.digitalocean.spaces_key',
    type: 'api_key',
    label: 'DigitalOcean Spaces Access Key',
    regex: /(?:spaces[_\-\s]?(?:access[_\-\s]?)?key|DO_SPACES_KEY)['":\s=]+([A-Z0-9]{20})/i,
    severity: 'critical',
    confidence: 0.87,
    contextWords: ['digitalocean', 'spaces', 'object storage', 's3', 'access key'],
    recommendation: 'Rotate this DigitalOcean Spaces key in the API settings.',
  },

  // ── Heroku API Key ───────────────────────────────────────────────────────────
  {
    id: 'secret.heroku.api_key',
    type: 'api_key',
    label: 'Heroku API Key',
    regex: /(?:heroku[_\-\s]?(?:api[_\-\s]?)?key|HEROKU_API_KEY)['":\s=]+([a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12})/i,
    severity: 'critical',
    confidence: 0.92,
    contextWords: ['heroku', 'dyno', 'deploy', 'api key', 'platform'],
    recommendation: 'Revoke this Heroku API key in your account settings and regenerate.',
  },

  // ── Cloudflare API Token ─────────────────────────────────────────────────────
  {
    id: 'secret.cloudflare.api_token',
    type: 'api_key',
    label: 'Cloudflare API Token',
    regex: /(?:cloudflare|CF)[_\-\s]?(?:api[_\-\s]?)?token['":\s=]+([a-zA-Z0-9_\-]{40})/i,
    severity: 'critical',
    confidence: 0.88,
    contextWords: ['cloudflare', 'cf', 'dns', 'zone', 'worker', 'api token'],
    recommendation: 'Revoke this Cloudflare API token in the Cloudflare dashboard.',
  },

  // ── Cloudflare Global API Key ─────────────────────────────────────────────────
  {
    id: 'secret.cloudflare.global_key',
    type: 'api_key',
    label: 'Cloudflare Global API Key',
    regex: /(?:cloudflare|CF)[_\-\s]?(?:global[_\-\s]?)?(?:api[_\-\s]?)?key['":\s=]+([a-f0-9]{37})/i,
    severity: 'critical',
    confidence: 0.87,
    contextWords: ['cloudflare', 'global api key', 'x-auth-key'],
    recommendation: 'Rotate your Cloudflare Global API Key immediately — prefer scoped API tokens instead.',
  },

  // ── Vercel Token ─────────────────────────────────────────────────────────────
  {
    id: 'secret.vercel.token',
    type: 'api_key',
    label: 'Vercel Access Token',
    regex: /vercel_[a-zA-Z0-9]{24}/i,
    severity: 'high',
    confidence: 0.93,
    contextWords: ['vercel', 'deploy', 'token', 'next.js', 'serverless'],
    recommendation: 'Revoke this Vercel token in your Vercel account settings.',
  },

  // ── Netlify PAT ──────────────────────────────────────────────────────────────
  {
    id: 'secret.netlify.pat',
    type: 'api_key',
    label: 'Netlify Personal Access Token',
    regex: /nfp_[a-zA-Z0-9]{40}/,
    severity: 'high',
    confidence: 0.97,
    contextWords: ['netlify', 'deploy', 'site', 'token', 'jamstack'],
    recommendation: 'Revoke this Netlify PAT in your Netlify user settings.',
  },

  // ── Mailchimp API Key ────────────────────────────────────────────────────────
  {
    id: 'secret.mailchimp.api_key',
    type: 'api_key',
    label: 'Mailchimp API Key',
    regex: /[a-f0-9]{32}-us[0-9]{1,2}/,
    severity: 'high',
    confidence: 0.92,
    contextWords: ['mailchimp', 'email', 'marketing', 'audience', 'campaign', 'api key'],
    recommendation: 'Revoke this Mailchimp API key in your Mailchimp account and generate a new one.',
  },

  // ── Postmark API Token ───────────────────────────────────────────────────────
  {
    id: 'secret.postmark.token',
    type: 'api_key',
    label: 'Postmark Server Token',
    regex: /(?:postmark[_\-\s]?(?:server[_\-\s]?)?token|POSTMARK_SERVER_TOKEN)['":\s=]+([a-f0-9\-]{36})/i,
    severity: 'high',
    confidence: 0.88,
    contextWords: ['postmark', 'email', 'transactional', 'server token', 'smtp'],
    recommendation: 'Revoke this Postmark server token in the Postmark dashboard.',
  },

  // ── Intercom API Token ───────────────────────────────────────────────────────
  {
    id: 'secret.intercom.token',
    type: 'api_key',
    label: 'Intercom Access Token',
    regex: /(?:intercom[_\-\s]?(?:access[_\-\s]?)?token|INTERCOM_ACCESS_TOKEN)['":\s=]+([a-zA-Z0-9_]{40,})/i,
    severity: 'high',
    confidence: 0.87,
    contextWords: ['intercom', 'customer', 'messaging', 'support', 'access token'],
    recommendation: 'Revoke this Intercom access token in your Intercom developer hub.',
  },

  // ── CircleCI Token ───────────────────────────────────────────────────────────
  {
    id: 'secret.circleci.token',
    type: 'api_key',
    label: 'CircleCI Personal API Token',
    regex: /CCIPAT_[a-zA-Z0-9]{40,}/,
    severity: 'high',
    confidence: 0.97,
    contextWords: ['circleci', 'ci', 'pipeline', 'build', 'token'],
    recommendation: 'Revoke this CircleCI token in your CircleCI personal API tokens settings.',
  },

  // ── Travis CI Token ──────────────────────────────────────────────────────────
  {
    id: 'secret.travisci.token',
    type: 'api_key',
    label: 'Travis CI API Token',
    regex: /(?:travis[_\-\s]?(?:api[_\-\s]?)?token|TRAVIS_API_TOKEN)['":\s=]+([a-zA-Z0-9_\-]{22})/i,
    severity: 'high',
    confidence: 0.85,
    contextWords: ['travis', 'travis-ci', 'ci', 'build', 'api token'],
    recommendation: 'Revoke this Travis CI API token in your Travis CI profile settings.',
  },

  // ── Jenkins API Token ─────────────────────────────────────────────────────────
  {
    id: 'secret.jenkins.token',
    type: 'api_key',
    label: 'Jenkins API Token',
    regex: /(?:jenkins[_\-\s]?(?:api[_\-\s]?)?token|JENKINS_API_TOKEN)['":\s=]+([a-f0-9]{32,})/i,
    severity: 'high',
    confidence: 0.85,
    contextWords: ['jenkins', 'ci', 'build', 'pipeline', 'api token'],
    recommendation: 'Revoke this Jenkins API token in your Jenkins user configuration.',
  },

  // ── GitLab Personal Access Token ─────────────────────────────────────────────
  {
    id: 'secret.gitlab.pat',
    type: 'api_key',
    label: 'GitLab Personal Access Token',
    regex: /glpat-[a-zA-Z0-9_\-]{20}/,
    severity: 'critical',
    confidence: 0.97,
    contextWords: ['gitlab', 'git', 'token', 'pat', 'access token'],
    recommendation: 'Revoke this GitLab PAT immediately in your GitLab user settings.',
  },

  // ── GitLab Pipeline Trigger Token ────────────────────────────────────────────
  {
    id: 'secret.gitlab.pipeline_trigger',
    type: 'api_key',
    label: 'GitLab Pipeline Trigger Token',
    regex: /glptt-[a-f0-9]{40}/,
    severity: 'high',
    confidence: 0.97,
    contextWords: ['gitlab', 'pipeline', 'trigger', 'ci', 'token'],
    recommendation: 'Revoke this GitLab pipeline trigger token in your project CI/CD settings.',
  },

  // ── GitLab Runner Registration Token ─────────────────────────────────────────
  {
    id: 'secret.gitlab.runner_token',
    type: 'api_key',
    label: 'GitLab Runner Registration Token',
    regex: /GR1348941[a-zA-Z0-9_\-]{20}/,
    severity: 'high',
    confidence: 0.97,
    contextWords: ['gitlab', 'runner', 'registration', 'ci', 'token'],
    recommendation: 'Reset this GitLab runner registration token in your GitLab project settings.',
  },

  // ── Bitbucket App Password ───────────────────────────────────────────────────
  {
    id: 'secret.bitbucket.app_password',
    type: 'api_key',
    label: 'Bitbucket App Password',
    regex: /(?:bitbucket[_\-\s]?(?:app[_\-\s]?)?password|BITBUCKET_APP_PASSWORD)['":\s=]+([a-zA-Z0-9]{20,})/i,
    severity: 'high',
    confidence: 0.85,
    contextWords: ['bitbucket', 'git', 'app password', 'repository', 'atlassian'],
    recommendation: 'Revoke this Bitbucket app password in your Bitbucket account settings.',
  },

  // ── Docker Hub Token ─────────────────────────────────────────────────────────
  {
    id: 'secret.dockerhub.token',
    type: 'api_key',
    label: 'Docker Hub Access Token',
    regex: /(?:docker[_\-\s]?(?:hub[_\-\s]?)?token|DOCKERHUB_TOKEN)['":\s=]+([a-zA-Z0-9_\-]{30,})/i,
    severity: 'high',
    confidence: 0.85,
    contextWords: ['docker', 'dockerhub', 'container', 'registry', 'image', 'token'],
    recommendation: 'Revoke this Docker Hub access token in your Docker Hub security settings.',
  },

  // ── Terraform Cloud Token ────────────────────────────────────────────────────
  {
    id: 'secret.terraform.token',
    type: 'api_key',
    label: 'Terraform Cloud Token',
    regex: /[a-zA-Z0-9]{14}\.atlasv1\.[a-zA-Z0-9_\-]{67,}/,
    severity: 'critical',
    confidence: 0.97,
    contextWords: ['terraform', 'tfc', 'hashicorp', 'workspace', 'token'],
    recommendation: 'Revoke this Terraform Cloud token in your Terraform Cloud user settings.',
  },

  // ── Pulumi Access Token ──────────────────────────────────────────────────────
  {
    id: 'secret.pulumi.token',
    type: 'api_key',
    label: 'Pulumi Access Token',
    regex: /pul-[a-f0-9]{40}/,
    severity: 'critical',
    confidence: 0.97,
    contextWords: ['pulumi', 'iac', 'infrastructure', 'stack', 'token'],
    recommendation: 'Revoke this Pulumi access token in your Pulumi account settings.',
  },

  // ── Redis AUTH Password in URL ────────────────────────────────────────────────
  {
    id: 'secret.redis.auth_password',
    type: 'api_key',
    label: 'Redis AUTH Password',
    regex: /redis(?:s)?:\/\/:[^@\s]+@[^\s'"]+/i,
    severity: 'high',
    confidence: 0.92,
    contextWords: ['redis', 'cache', 'auth', 'password', 'connection'],
    recommendation: 'Remove Redis AUTH credentials from URLs and use environment variables.',
  },

  // ── Elasticsearch API Key ─────────────────────────────────────────────────────
  {
    id: 'secret.elasticsearch.api_key',
    type: 'api_key',
    label: 'Elasticsearch API Key',
    regex: /(?:elasticsearch[_\-\s]?api[_\-\s]?key|ES_API_KEY)['":\s=]+([a-zA-Z0-9_=\-]{40,})/i,
    severity: 'high',
    confidence: 0.87,
    contextWords: ['elasticsearch', 'elastic', 'kibana', 'api key', 'search'],
    recommendation: 'Invalidate this Elasticsearch API key in the Kibana Security settings.',
  },

  // ── CockroachDB Connection String ────────────────────────────────────────────
  {
    id: 'secret.cockroachdb.connection',
    type: 'connection_string',
    label: 'CockroachDB Connection String',
    regex: /(?:cockroach(?:db)?):\/\/[^\s'"<>]+/i,
    severity: 'critical',
    confidence: 0.95,
    contextWords: ['cockroach', 'cockroachdb', 'crdb', 'database', 'connection'],
    recommendation: 'Remove CockroachDB connection strings — they contain credentials.',
  },

  // ── Square Access Token ──────────────────────────────────────────────────────
  {
    id: 'secret.square.access_token',
    type: 'api_key',
    label: 'Square Access Token',
    regex: /EAAAl[0-9a-zA-Z_\-]{50,}/,
    severity: 'critical',
    confidence: 0.95,
    contextWords: ['square', 'payment', 'pos', 'access token', 'merchant'],
    recommendation: 'Revoke this Square access token in the Square Developer Console.',
  },

  // ── Square OAuth Token ───────────────────────────────────────────────────────
  {
    id: 'secret.square.oauth_token',
    type: 'api_key',
    label: 'Square OAuth Token',
    regex: /sq0[a-z]tp-[a-zA-Z0-9_\-]{22}/,
    severity: 'critical',
    confidence: 0.97,
    contextWords: ['square', 'oauth', 'payment', 'token', 'merchant'],
    recommendation: 'Revoke this Square OAuth token immediately via the Square Developer Console.',
  },

  // ── PayPal Client ID / Secret ─────────────────────────────────────────────────
  {
    id: 'secret.paypal.client_secret',
    type: 'api_key',
    label: 'PayPal Client Secret',
    regex: /(?:paypal[_\-\s]?client[_\-\s]?secret|PAYPAL_CLIENT_SECRET)['":\s=]+([a-zA-Z0-9_\-]{50,})/i,
    severity: 'critical',
    confidence: 0.88,
    contextWords: ['paypal', 'payment', 'client secret', 'oauth', 'merchant'],
    recommendation: 'Rotate this PayPal client secret in the PayPal Developer Dashboard.',
  },

  // ── Braintree Access Token ───────────────────────────────────────────────────
  {
    id: 'secret.braintree.access_token',
    type: 'api_key',
    label: 'Braintree Access Token',
    regex: /access_token\$(?:production|sandbox)\$[a-z0-9]{16}\$[a-f0-9]{32}/,
    severity: 'critical',
    confidence: 0.97,
    contextWords: ['braintree', 'payment', 'paypal', 'access token', 'merchant'],
    recommendation: 'Revoke this Braintree access token in the Braintree Control Panel.',
  },

  // ── Auth0 Client Secret ──────────────────────────────────────────────────────
  {
    id: 'secret.auth0.client_secret',
    type: 'api_key',
    label: 'Auth0 Client Secret',
    regex: /(?:auth0[_\-\s]?client[_\-\s]?secret|AUTH0_CLIENT_SECRET)['":\s=]+([a-zA-Z0-9_\-]{32,})/i,
    severity: 'critical',
    confidence: 0.88,
    contextWords: ['auth0', 'authentication', 'client secret', 'oauth', 'tenant'],
    recommendation: 'Rotate this Auth0 client secret in the Auth0 Dashboard.',
  },

  // ── Auth0 Management API Token ───────────────────────────────────────────────
  {
    id: 'secret.auth0.management_token',
    type: 'api_key',
    label: 'Auth0 Management API Token',
    regex: /(?:auth0[_\-\s]?management[_\-\s]?(?:api[_\-\s]?)?token|AUTH0_MANAGEMENT_TOKEN)['":\s=]+([a-zA-Z0-9_\-\.]{50,})/i,
    severity: 'critical',
    confidence: 0.87,
    contextWords: ['auth0', 'management api', 'token', 'authentication', 'admin'],
    recommendation: 'Revoke this Auth0 Management API token — it grants admin access to your tenant.',
  },

  // ── Okta API Token ───────────────────────────────────────────────────────────
  {
    id: 'secret.okta.api_token',
    type: 'api_key',
    label: 'Okta API Token',
    regex: /(?:okta[_\-\s]?(?:api[_\-\s]?)?token|OKTA_API_TOKEN)['":\s=]+(00[a-zA-Z0-9_\-]{38})/i,
    severity: 'critical',
    confidence: 0.90,
    contextWords: ['okta', 'identity', 'sso', 'api token', 'authentication'],
    recommendation: 'Revoke this Okta API token in the Okta Admin Console under Security > API.',
  },

  // ── Keycloak Client Secret ───────────────────────────────────────────────────
  {
    id: 'secret.keycloak.client_secret',
    type: 'api_key',
    label: 'Keycloak Client Secret',
    regex: /(?:keycloak[_\-\s]?client[_\-\s]?secret|KEYCLOAK_CLIENT_SECRET)['":\s=]+([a-zA-Z0-9_\-]{32,})/i,
    severity: 'critical',
    confidence: 0.87,
    contextWords: ['keycloak', 'identity', 'oauth', 'client secret', 'realm'],
    recommendation: 'Regenerate this Keycloak client secret in the Keycloak admin console.',
  },

  // ── Datadog API Key ───────────────────────────────────────────────────────────
  {
    id: 'secret.datadog.api_key',
    type: 'api_key',
    label: 'Datadog API Key',
    regex: /(?:datadog|DD)[_\-\s]?(?:api[_\-\s]?)?key['":\s=]+([a-f0-9]{32})/i,
    severity: 'high',
    confidence: 0.88,
    contextWords: ['datadog', 'monitoring', 'metrics', 'apm', 'api key'],
    recommendation: 'Revoke this Datadog API key in the Datadog Organization Settings.',
  },

  // ── New Relic License Key ─────────────────────────────────────────────────────
  {
    id: 'secret.newrelic.license_key',
    type: 'api_key',
    label: 'New Relic License Key',
    regex: /NRAK-[A-Z0-9]{27}/,
    severity: 'high',
    confidence: 0.97,
    contextWords: ['new relic', 'newrelic', 'apm', 'license key', 'monitoring'],
    recommendation: 'Rotate this New Relic license key in the New Relic account settings.',
  },

  // ── New Relic API Key ─────────────────────────────────────────────────────────
  {
    id: 'secret.newrelic.api_key',
    type: 'api_key',
    label: 'New Relic User API Key',
    regex: /NRAK-[A-Z0-9]{27}|(?:new[_\-\s]?relic[_\-\s]?(?:api[_\-\s]?)?key|NEWRELIC_API_KEY)['":\s=]+([a-zA-Z0-9_\-]{40,})/i,
    severity: 'high',
    confidence: 0.87,
    contextWords: ['new relic', 'newrelic', 'api key', 'monitoring', 'insights'],
    recommendation: 'Revoke this New Relic API key in the New Relic account API keys settings.',
  },

  // ── Sentry DSN ───────────────────────────────────────────────────────────────
  {
    id: 'secret.sentry.dsn',
    type: 'api_key',
    label: 'Sentry DSN',
    regex: /https:\/\/[a-f0-9]{32}@[a-z0-9]+\.ingest\.sentry\.io\/[0-9]+/,
    severity: 'high',
    confidence: 0.97,
    contextWords: ['sentry', 'dsn', 'error tracking', 'monitoring', 'ingest'],
    recommendation: 'Rotate this Sentry DSN in your Sentry project settings — it contains an auth token.',
  },

  // ── Sentry Auth Token ─────────────────────────────────────────────────────────
  {
    id: 'secret.sentry.auth_token',
    type: 'api_key',
    label: 'Sentry Auth Token',
    regex: /sntrys_[a-zA-Z0-9_]{64,}/,
    severity: 'high',
    confidence: 0.97,
    contextWords: ['sentry', 'auth token', 'api', 'monitoring'],
    recommendation: 'Revoke this Sentry auth token in your Sentry user settings.',
  },

  // ── PagerDuty API Key ─────────────────────────────────────────────────────────
  {
    id: 'secret.pagerduty.api_key',
    type: 'api_key',
    label: 'PagerDuty API Key',
    regex: /(?:pagerduty[_\-\s]?(?:api[_\-\s]?)?key|PD_API_KEY|PAGERDUTY_API_KEY)['":\s=]+([a-zA-Z0-9+_\-]{20,})/i,
    severity: 'high',
    confidence: 0.87,
    contextWords: ['pagerduty', 'incident', 'on-call', 'api key', 'alerting'],
    recommendation: 'Revoke this PagerDuty API key in the PagerDuty API access keys settings.',
  },

  // ── Grafana API Key ───────────────────────────────────────────────────────────
  {
    id: 'secret.grafana.api_key',
    type: 'api_key',
    label: 'Grafana API Key',
    regex: /(?:grafana[_\-\s]?(?:api[_\-\s]?)?key|GRAFANA_API_KEY)['":\s=]+([a-zA-Z0-9_=\-]{40,})/i,
    severity: 'high',
    confidence: 0.87,
    contextWords: ['grafana', 'dashboard', 'monitoring', 'api key', 'visualization'],
    recommendation: 'Revoke this Grafana API key in the Grafana organization settings.',
  },

  // ── Replicate API Token ───────────────────────────────────────────────────────
  {
    id: 'secret.replicate.token',
    type: 'api_key',
    label: 'Replicate API Token',
    regex: /r8_[a-zA-Z0-9]{37}/,
    severity: 'high',
    confidence: 0.97,
    contextWords: ['replicate', 'ai', 'ml', 'model', 'inference', 'token'],
    recommendation: 'Revoke this Replicate API token in your Replicate account settings.',
  },

  // ── Cohere API Key ────────────────────────────────────────────────────────────
  {
    id: 'secret.cohere.api_key',
    type: 'api_key',
    label: 'Cohere API Key',
    regex: /(?:cohere[_\-\s]?(?:api[_\-\s]?)?key|COHERE_API_KEY)['":\s=]+([a-zA-Z0-9]{40})/i,
    severity: 'high',
    confidence: 0.87,
    contextWords: ['cohere', 'nlp', 'ai', 'embeddings', 'api key'],
    recommendation: 'Revoke this Cohere API key in your Cohere dashboard.',
  },

  // ── Mistral API Key ───────────────────────────────────────────────────────────
  {
    id: 'secret.mistral.api_key',
    type: 'api_key',
    label: 'Mistral API Key',
    regex: /(?:mistral[_\-\s]?(?:api[_\-\s]?)?key|MISTRAL_API_KEY)['":\s=]+([a-zA-Z0-9]{32})/i,
    severity: 'high',
    confidence: 0.87,
    contextWords: ['mistral', 'ai', 'llm', 'api key', 'inference'],
    recommendation: 'Revoke this Mistral API key in your Mistral AI console.',
  },

  // ── Groq API Key ──────────────────────────────────────────────────────────────
  {
    id: 'secret.groq.api_key',
    type: 'api_key',
    label: 'Groq API Key',
    regex: /gsk_[a-zA-Z0-9]{52}/,
    severity: 'high',
    confidence: 0.97,
    contextWords: ['groq', 'ai', 'llm', 'api key', 'inference', 'llama'],
    recommendation: 'Revoke this Groq API key in your Groq console.',
  },

  // ── Shopify Admin Access Token ────────────────────────────────────────────────
  {
    id: 'secret.shopify.access_token',
    type: 'api_key',
    label: 'Shopify Admin API Access Token',
    regex: /shpat_[a-fA-F0-9]{32}/,
    severity: 'critical',
    confidence: 0.97,
    contextWords: ['shopify', 'ecommerce', 'store', 'admin api', 'access token'],
    recommendation: 'Revoke this Shopify access token in your Shopify Partners or app settings.',
  },

  // ── Shopify Shared Secret ─────────────────────────────────────────────────────
  {
    id: 'secret.shopify.shared_secret',
    type: 'api_key',
    label: 'Shopify Shared Secret',
    regex: /shpss_[a-fA-F0-9]{32}/,
    severity: 'critical',
    confidence: 0.97,
    contextWords: ['shopify', 'webhook', 'shared secret', 'hmac', 'store'],
    recommendation: 'Rotate this Shopify shared secret in your app configuration.',
  },

  // ── Algolia Admin API Key ─────────────────────────────────────────────────────
  {
    id: 'secret.algolia.admin_key',
    type: 'api_key',
    label: 'Algolia Admin API Key',
    regex: /(?:algolia[_\-\s]?(?:admin[_\-\s]?)?(?:api[_\-\s]?)?key|ALGOLIA_ADMIN_KEY)['":\s=]+([a-f0-9]{32})/i,
    severity: 'critical',
    confidence: 0.88,
    contextWords: ['algolia', 'search', 'admin key', 'index', 'api key'],
    recommendation: 'Revoke this Algolia admin API key in the Algolia dashboard — it has full write access.',
  },

  // ── Algolia Search-Only Key ───────────────────────────────────────────────────
  {
    id: 'secret.algolia.search_key',
    type: 'api_key',
    label: 'Algolia Search-Only API Key',
    regex: /(?:algolia[_\-\s]?(?:search[_\-\s]?(?:only[_\-\s]?)?)?(?:api[_\-\s]?)?key|ALGOLIA_SEARCH_KEY)['":\s=]+([a-f0-9]{32})/i,
    severity: 'high',
    confidence: 0.85,
    contextWords: ['algolia', 'search', 'search key', 'index', 'read-only'],
    recommendation: 'Remove this Algolia search key from agent memory — though read-only, it can expose your index data.',
  },

  // ── Mapbox Access Token ───────────────────────────────────────────────────────
  {
    id: 'secret.mapbox.token',
    type: 'api_key',
    label: 'Mapbox Access Token',
    regex: /pk\.eyJ1[a-zA-Z0-9._\-]{40,}/,
    severity: 'high',
    confidence: 0.97,
    contextWords: ['mapbox', 'maps', 'geocoding', 'token', 'gl js'],
    recommendation: 'Delete this Mapbox token and create a new one with restricted scopes and allowed URLs.',
  },

  // ── Segment Write Key ─────────────────────────────────────────────────────────
  {
    id: 'secret.segment.write_key',
    type: 'api_key',
    label: 'Segment Write Key',
    regex: /(?:segment[_\-\s]?write[_\-\s]?key|SEGMENT_WRITE_KEY)['":\s=]+([a-zA-Z0-9]{20,})/i,
    severity: 'high',
    confidence: 0.87,
    contextWords: ['segment', 'analytics', 'write key', 'tracking', 'events'],
    recommendation: 'Rotate this Segment write key in your Segment source settings.',
  },

  // ── LaunchDarkly SDK Key ──────────────────────────────────────────────────────
  {
    id: 'secret.launchdarkly.sdk_key',
    type: 'api_key',
    label: 'LaunchDarkly SDK Key',
    regex: /sdk-[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}/,
    severity: 'high',
    confidence: 0.95,
    contextWords: ['launchdarkly', 'feature flag', 'sdk key', 'toggle', 'flag'],
    recommendation: 'Rotate this LaunchDarkly SDK key in your LaunchDarkly project settings.',
  },

  // ══════════════════════════════════════════════════════════════════════════════
  // Cloud / Infrastructure — Additional Providers
  // ══════════════════════════════════════════════════════════════════════════════

  // ── IBM Cloud API Key ─────────────────────────────────────────────────────────
  {
    id: 'secret.ibm.api_key',
    type: 'api_key',
    label: 'IBM Cloud API Key',
    regex: /(?:ibm[_\-\s]?(?:cloud[_\-\s]?)?(?:api[_\-\s]?)?key|IBM_API_KEY)['":\s=]+(ibm_cloud_[a-zA-Z0-9_\-]{20,}|[a-zA-Z0-9_\-]{43,44})/i,
    severity: 'critical',
    confidence: 0.87,
    contextWords: ['ibm', 'ibm cloud', 'watson', 'api key', 'iam', 'cloud foundry'],
    recommendation: 'Rotate this IBM Cloud API key in the IBM Cloud IAM console.',
  },

  // ── Oracle Cloud OCID ─────────────────────────────────────────────────────────
  {
    id: 'secret.oracle.ocid',
    type: 'api_key',
    label: 'Oracle Cloud OCID',
    regex: /ocid1\.[a-z]{1,30}\.[a-z0-9]{1,10}\.[a-z0-9\-]*\.[a-zA-Z0-9]{20,}/,
    severity: 'high',
    confidence: 0.90,
    contextWords: ['oracle', 'oci', 'ocid', 'tenancy', 'compartment', 'cloud'],
    recommendation: 'Remove Oracle Cloud OCIDs — they uniquely identify cloud resources.',
  },

  // ── Alibaba Cloud AccessKey ID ────────────────────────────────────────────────
  {
    id: 'secret.alibaba.access_key',
    type: 'api_key',
    label: 'Alibaba Cloud AccessKey',
    regex: /(?<![A-Z0-9])LTAI[0-9A-Za-z]{12,24}(?![A-Z0-9])/,
    severity: 'critical',
    confidence: 0.92,
    contextWords: ['alibaba', 'aliyun', 'access key', 'aliyuncs', 'oss', 'ecs'],
    recommendation: 'Rotate this Alibaba Cloud AccessKey in the Alibaba Cloud RAM console.',
  },

  // ── Linode API Token ──────────────────────────────────────────────────────────
  {
    id: 'secret.linode.api_token',
    type: 'api_key',
    label: 'Linode API Token',
    regex: /(?:linode[_\-\s]?(?:api[_\-\s]?)?token|LINODE_API_TOKEN|LINODE_TOKEN)['":\s=]+([a-f0-9]{64})/i,
    severity: 'critical',
    confidence: 0.88,
    contextWords: ['linode', 'akamai cloud', 'token', 'api', 'linode-cli'],
    recommendation: 'Revoke this Linode API token in the Linode Cloud Manager.',
  },

  // ── Vultr API Key ─────────────────────────────────────────────────────────────
  {
    id: 'secret.vultr.api_key',
    type: 'api_key',
    label: 'Vultr API Key',
    regex: /(?:vultr[_\-\s]?(?:api[_\-\s]?)?key|VULTR_API_KEY)['":\s=]+([A-Z0-9]{36})/i,
    severity: 'critical',
    confidence: 0.87,
    contextWords: ['vultr', 'vps', 'cloud', 'api key', 'server'],
    recommendation: 'Revoke this Vultr API key in the Vultr account API settings.',
  },

  // ── Hetzner API Token ─────────────────────────────────────────────────────────
  {
    id: 'secret.hetzner.api_token',
    type: 'api_key',
    label: 'Hetzner API Token',
    regex: /(?:hetzner[_\-\s]?(?:api[_\-\s]?)?token|HETZNER_API_TOKEN)['":\s=]+([a-zA-Z0-9]{64})/i,
    severity: 'critical',
    confidence: 0.87,
    contextWords: ['hetzner', 'hcloud', 'server', 'api token', 'cloud'],
    recommendation: 'Revoke this Hetzner API token in the Hetzner Cloud console.',
  },

  // ── Scaleway API Key ──────────────────────────────────────────────────────────
  {
    id: 'secret.scaleway.api_key',
    type: 'api_key',
    label: 'Scaleway API Key',
    regex: /(?:scaleway[_\-\s]?(?:secret[_\-\s]?)?key|SCW_SECRET_KEY)['":\s=]+([a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12})/i,
    severity: 'critical',
    confidence: 0.88,
    contextWords: ['scaleway', 'scw', 'cloud', 'secret key', 'api'],
    recommendation: 'Revoke this Scaleway secret key in the Scaleway IAM console.',
  },

  // ── OVH Application Key/Secret ────────────────────────────────────────────────
  {
    id: 'secret.ovh.app_secret',
    type: 'api_key',
    label: 'OVH Application Secret',
    regex: /(?:ovh[_\-\s]?(?:application[_\-\s]?)?secret|OVH_APPLICATION_SECRET|OVH_APP_SECRET)['":\s=]+([a-zA-Z0-9]{32,})/i,
    severity: 'critical',
    confidence: 0.87,
    contextWords: ['ovh', 'ovhcloud', 'application secret', 'api', 'consumer key'],
    recommendation: 'Revoke this OVH application secret in the OVH API console.',
  },

  // ── Backblaze B2 Application Key ──────────────────────────────────────────────
  {
    id: 'secret.backblaze.app_key',
    type: 'api_key',
    label: 'Backblaze B2 Application Key',
    regex: /(?:backblaze[_\-\s]?(?:b2[_\-\s]?)?(?:application[_\-\s]?)?key|B2_APPLICATION_KEY)['":\s=]+([a-zA-Z0-9+/]{31})/i,
    severity: 'critical',
    confidence: 0.87,
    contextWords: ['backblaze', 'b2', 'application key', 'bucket', 'storage'],
    recommendation: 'Revoke this Backblaze B2 application key in the Backblaze account settings.',
  },

  // ── Wasabi Access Key ─────────────────────────────────────────────────────────
  {
    id: 'secret.wasabi.access_key',
    type: 'api_key',
    label: 'Wasabi Access Key',
    regex: /(?:wasabi[_\-\s]?(?:access[_\-\s]?)?key|WASABI_ACCESS_KEY)['":\s=]+([A-Z0-9]{20})/i,
    severity: 'critical',
    confidence: 0.85,
    contextWords: ['wasabi', 'object storage', 's3', 'access key', 'bucket'],
    recommendation: 'Rotate this Wasabi access key in the Wasabi management console.',
  },

  // ── Cloudinary URL ────────────────────────────────────────────────────────────
  {
    id: 'secret.cloudinary.url',
    type: 'api_key',
    label: 'Cloudinary API URL',
    regex: /cloudinary:\/\/[0-9]+:[a-zA-Z0-9_\-]+@[a-zA-Z0-9]+/,
    severity: 'critical',
    confidence: 0.97,
    contextWords: ['cloudinary', 'image', 'video', 'cdn', 'media', 'upload'],
    recommendation: 'Regenerate your Cloudinary API secret and remove this URL from memory.',
  },

  // ══════════════════════════════════════════════════════════════════════════════
  // DevOps / CI — Additional Platforms
  // ══════════════════════════════════════════════════════════════════════════════

  // ── Drone CI Token ────────────────────────────────────────────────────────────
  {
    id: 'secret.drone.token',
    type: 'api_key',
    label: 'Drone CI Token',
    regex: /(?:drone[_\-\s]?(?:server[_\-\s]?)?token|DRONE_TOKEN)['":\s=]+([a-zA-Z0-9_\-]{40,})/i,
    severity: 'high',
    confidence: 0.85,
    contextWords: ['drone', 'drone ci', 'ci', 'pipeline', 'token'],
    recommendation: 'Revoke this Drone CI token in your Drone user settings.',
  },

  // ── Buildkite Agent Token ─────────────────────────────────────────────────────
  {
    id: 'secret.buildkite.agent_token',
    type: 'api_key',
    label: 'Buildkite Agent Token',
    regex: /(?:buildkite[_\-\s]?(?:agent[_\-\s]?)?token|BUILDKITE_AGENT_TOKEN)['":\s=]+([a-zA-Z0-9_\-]{28,})/i,
    severity: 'high',
    confidence: 0.87,
    contextWords: ['buildkite', 'agent', 'ci', 'pipeline', 'token'],
    recommendation: 'Revoke this Buildkite agent token in the Buildkite cluster settings.',
  },

  // ── Semaphore CI Token ────────────────────────────────────────────────────────
  {
    id: 'secret.semaphore.token',
    type: 'api_key',
    label: 'Semaphore CI Token',
    regex: /(?:semaphore[_\-\s]?(?:api[_\-\s]?)?token|SEMAPHORE_API_TOKEN)['":\s=]+([a-zA-Z0-9_\-]{20,})/i,
    severity: 'high',
    confidence: 0.85,
    contextWords: ['semaphore', 'semaphoreci', 'ci', 'pipeline', 'token'],
    recommendation: 'Revoke this Semaphore CI token in your Semaphore profile settings.',
  },

  // ── AppVeyor API Token ────────────────────────────────────────────────────────
  {
    id: 'secret.appveyor.token',
    type: 'api_key',
    label: 'AppVeyor API Token',
    regex: /(?:appveyor[_\-\s]?(?:api[_\-\s]?)?token|APPVEYOR_API_TOKEN)['":\s=]+([a-zA-Z0-9_\-+]{30,})/i,
    severity: 'high',
    confidence: 0.85,
    contextWords: ['appveyor', 'ci', 'build', 'token', 'windows'],
    recommendation: 'Revoke this AppVeyor API token in your AppVeyor account settings.',
  },

  // ── TeamCity Token ────────────────────────────────────────────────────────────
  {
    id: 'secret.teamcity.token',
    type: 'api_key',
    label: 'TeamCity API Token',
    regex: /(?:teamcity[_\-\s]?(?:api[_\-\s]?)?token|TEAMCITY_TOKEN)['":\s=]+([a-zA-Z0-9_\-]{20,})/i,
    severity: 'high',
    confidence: 0.85,
    contextWords: ['teamcity', 'jetbrains', 'ci', 'build', 'token'],
    recommendation: 'Revoke this TeamCity token in the TeamCity user profile.',
  },

  // ── Argo CD Auth Token ────────────────────────────────────────────────────────
  {
    id: 'secret.argocd.token',
    type: 'api_key',
    label: 'Argo CD Auth Token',
    regex: /(?:argocd[_\-\s]?(?:auth[_\-\s]?)?token|ARGOCD_AUTH_TOKEN)['":\s=]+([a-zA-Z0-9._\-]{40,})/i,
    severity: 'critical',
    confidence: 0.87,
    contextWords: ['argocd', 'argo', 'kubernetes', 'gitops', 'token', 'auth'],
    recommendation: 'Revoke this Argo CD auth token in the Argo CD user interface.',
  },

  // ── Bamboo API Token ──────────────────────────────────────────────────────────
  {
    id: 'secret.bamboo.token',
    type: 'api_key',
    label: 'Bamboo API Token',
    regex: /(?:bamboo[_\-\s]?(?:api[_\-\s]?)?token|BAMBOO_API_TOKEN)['":\s=]+([a-zA-Z0-9_\-]{20,})/i,
    severity: 'high',
    confidence: 0.83,
    contextWords: ['bamboo', 'atlassian', 'ci', 'build', 'token'],
    recommendation: 'Revoke this Bamboo API token in the Bamboo user profile settings.',
  },

  // ══════════════════════════════════════════════════════════════════════════════
  // Messaging / Communication — Additional Services
  // ══════════════════════════════════════════════════════════════════════════════

  // ── LINE Channel Access Token ─────────────────────────────────────────────────
  {
    id: 'secret.line.channel_token',
    type: 'api_key',
    label: 'LINE Channel Access Token',
    regex: /(?:line[_\-\s]?(?:channel[_\-\s]?)?(?:access[_\-\s]?)?token|LINE_CHANNEL_ACCESS_TOKEN)['":\s=]+([a-zA-Z0-9+/=]{100,})/i,
    severity: 'critical',
    confidence: 0.87,
    contextWords: ['line', 'line bot', 'messaging api', 'channel token', 'webhook'],
    recommendation: 'Revoke this LINE channel access token in the LINE Developers console.',
  },

  // ── Vonage / Nexmo API Key+Secret ─────────────────────────────────────────────
  {
    id: 'secret.vonage.api_secret',
    type: 'api_key',
    label: 'Vonage/Nexmo API Secret',
    regex: /(?:vonage|nexmo)[_\-\s]?(?:api[_\-\s]?)?secret['":\s=]+([a-zA-Z0-9]{16,})/i,
    severity: 'critical',
    confidence: 0.87,
    contextWords: ['vonage', 'nexmo', 'sms', 'api secret', 'messaging'],
    recommendation: 'Rotate this Vonage/Nexmo API secret in the Vonage API dashboard.',
  },

  // ── Plivo Auth Token ──────────────────────────────────────────────────────────
  {
    id: 'secret.plivo.auth_token',
    type: 'api_key',
    label: 'Plivo Auth Token',
    regex: /(?:plivo[_\-\s]?auth[_\-\s]?token|PLIVO_AUTH_TOKEN)['":\s=]+([a-zA-Z0-9_\-]{40})/i,
    severity: 'critical',
    confidence: 0.87,
    contextWords: ['plivo', 'sms', 'voice', 'auth token', 'telephony'],
    recommendation: 'Rotate this Plivo auth token in the Plivo console.',
  },

  // ── MessageBird API Key ───────────────────────────────────────────────────────
  {
    id: 'secret.messagebird.api_key',
    type: 'api_key',
    label: 'MessageBird API Key',
    regex: /(?:messagebird[_\-\s]?(?:api[_\-\s]?)?key|MESSAGEBIRD_API_KEY)['":\s=]+([a-zA-Z0-9]{25})/i,
    severity: 'critical',
    confidence: 0.87,
    contextWords: ['messagebird', 'bird', 'sms', 'whatsapp', 'api key', 'messaging'],
    recommendation: 'Revoke this MessageBird API key in the MessageBird dashboard.',
  },

  // ── Pusher App Secret ─────────────────────────────────────────────────────────
  {
    id: 'secret.pusher.app_secret',
    type: 'api_key',
    label: 'Pusher App Secret',
    regex: /(?:pusher[_\-\s]?(?:app[_\-\s]?)?secret|PUSHER_APP_SECRET)['":\s=]+([a-f0-9]{20})/i,
    severity: 'high',
    confidence: 0.87,
    contextWords: ['pusher', 'realtime', 'websocket', 'channels', 'app secret'],
    recommendation: 'Rotate this Pusher app secret in the Pusher dashboard.',
  },

  // ── Ably API Key ──────────────────────────────────────────────────────────────
  {
    id: 'secret.ably.api_key',
    type: 'api_key',
    label: 'Ably API Key',
    regex: /(?:[a-zA-Z0-9_\-]{8,}\.([a-zA-Z0-9_\-]{8,})):([a-zA-Z0-9_\-+/=]{32,})/,
    severity: 'high',
    confidence: 0.82,
    contextWords: ['ably', 'realtime', 'pubsub', 'api key', 'messaging'],
    recommendation: 'Revoke this Ably API key in the Ably dashboard.',
  },

  // ── PubNub Subscribe/Publish Key ──────────────────────────────────────────────
  {
    id: 'secret.pubnub.key',
    type: 'api_key',
    label: 'PubNub Subscribe/Publish Key',
    regex: /(?:pubnub[_\-\s]?(?:subscribe|publish)[_\-\s]?key|PUBNUB_(?:SUB|PUB)_KEY)['":\s=]+([a-zA-Z0-9_\-]{36,})/i,
    severity: 'high',
    confidence: 0.85,
    contextWords: ['pubnub', 'pubsub', 'realtime', 'subscribe key', 'publish key'],
    recommendation: 'Rotate the PubNub keys in the PubNub Admin Portal.',
  },

  // ══════════════════════════════════════════════════════════════════════════════
  // Analytics / Tracking
  // ══════════════════════════════════════════════════════════════════════════════

  // ── Mixpanel API Secret ───────────────────────────────────────────────────────
  {
    id: 'secret.mixpanel.api_secret',
    type: 'api_key',
    label: 'Mixpanel API Secret',
    regex: /(?:mixpanel[_\-\s]?(?:api[_\-\s]?)?secret|MIXPANEL_API_SECRET)['":\s=]+([a-f0-9]{32})/i,
    severity: 'high',
    confidence: 0.87,
    contextWords: ['mixpanel', 'analytics', 'events', 'api secret', 'tracking'],
    recommendation: 'Rotate this Mixpanel API secret in the Mixpanel project settings.',
  },

  // ── Amplitude API Key ─────────────────────────────────────────────────────────
  {
    id: 'secret.amplitude.api_key',
    type: 'api_key',
    label: 'Amplitude API Key',
    regex: /(?:amplitude[_\-\s]?(?:api[_\-\s]?)?key|AMPLITUDE_API_KEY)['":\s=]+([a-f0-9]{32})/i,
    severity: 'high',
    confidence: 0.85,
    contextWords: ['amplitude', 'analytics', 'events', 'api key', 'tracking'],
    recommendation: 'Rotate this Amplitude API key in the Amplitude project settings.',
  },

  // ── Snowflake Credentials ─────────────────────────────────────────────────────
  {
    id: 'secret.snowflake.credentials',
    type: 'connection_string',
    label: 'Snowflake Connection Credentials',
    regex: /(?:snowflake[_\-\s]?(?:password|private[_\-\s]?key)|SNOWFLAKE_PASSWORD)['":\s=]+([^\s'"]{8,})/i,
    severity: 'critical',
    confidence: 0.87,
    contextWords: ['snowflake', 'data warehouse', 'account', 'warehouse', 'schema', 'password'],
    recommendation: 'Rotate this Snowflake password and remove from memory.',
  },

  // ══════════════════════════════════════════════════════════════════════════════
  // CMS / Content Management
  // ══════════════════════════════════════════════════════════════════════════════

  // ── Contentful Management Token ───────────────────────────────────────────────
  {
    id: 'secret.contentful.management_token',
    type: 'api_key',
    label: 'Contentful Management API Token',
    regex: /(?:contentful[_\-\s]?(?:management[_\-\s]?)?(?:api[_\-\s]?)?token|CONTENTFUL_MANAGEMENT_TOKEN)['":\s=]+([a-zA-Z0-9_\-]{43,})/i,
    severity: 'critical',
    confidence: 0.87,
    contextWords: ['contentful', 'cms', 'content', 'management token', 'space'],
    recommendation: 'Revoke this Contentful management token in the Contentful web app.',
  },

  // ── Contentful Delivery/Preview Token ────────────────────────────────────────
  {
    id: 'secret.contentful.delivery_token',
    type: 'api_key',
    label: 'Contentful Delivery/Preview API Token',
    regex: /(?:contentful[_\-\s]?(?:delivery|preview)[_\-\s]?(?:api[_\-\s]?)?token|CONTENTFUL_(?:DELIVERY|PREVIEW)_TOKEN)['":\s=]+([a-zA-Z0-9_\-]{43,})/i,
    severity: 'high',
    confidence: 0.85,
    contextWords: ['contentful', 'cms', 'delivery token', 'preview token', 'content api'],
    recommendation: 'Revoke this Contentful delivery/preview token in the Contentful space settings.',
  },

  // ── Sanity Project Token ──────────────────────────────────────────────────────
  {
    id: 'secret.sanity.token',
    type: 'api_key',
    label: 'Sanity API Token',
    regex: /(?:sanity[_\-\s]?(?:api[_\-\s]?)?token|SANITY_API_TOKEN)['":\s=]+([a-zA-Z0-9_\-]{40,})/i,
    severity: 'high',
    confidence: 0.85,
    contextWords: ['sanity', 'cms', 'content', 'api token', 'studio'],
    recommendation: 'Revoke this Sanity API token in the Sanity management console.',
  },

  // ── Ghost Admin API Key ───────────────────────────────────────────────────────
  {
    id: 'secret.ghost.admin_key',
    type: 'api_key',
    label: 'Ghost Admin API Key',
    regex: /(?:ghost[_\-\s]?(?:admin[_\-\s]?)?(?:api[_\-\s]?)?key|GHOST_ADMIN_API_KEY)['":\s=]+([a-f0-9]{24}:[a-f0-9]{64})/i,
    severity: 'critical',
    confidence: 0.90,
    contextWords: ['ghost', 'cms', 'blog', 'admin api', 'admin key'],
    recommendation: 'Revoke this Ghost Admin API key in the Ghost Admin settings.',
  },

  // ── WordPress Application Password ───────────────────────────────────────────
  {
    id: 'secret.wordpress.app_password',
    type: 'api_key',
    label: 'WordPress Application Password',
    regex: /(?:wordpress[_\-\s]?(?:app(?:lication)?[_\-\s]?)?password|WP_APP_PASSWORD)['":\s=]+([A-Za-z0-9 ]{24,})/i,
    severity: 'high',
    confidence: 0.82,
    contextWords: ['wordpress', 'wp', 'application password', 'rest api', 'xmlrpc'],
    recommendation: 'Revoke this WordPress application password in the WordPress user profile.',
  },

  // ── Strapi API Token ──────────────────────────────────────────────────────────
  {
    id: 'secret.strapi.token',
    type: 'api_key',
    label: 'Strapi API Token',
    regex: /(?:strapi[_\-\s]?(?:api[_\-\s]?)?token|STRAPI_TOKEN)['":\s=]+([a-zA-Z0-9_\-]{40,})/i,
    severity: 'high',
    confidence: 0.83,
    contextWords: ['strapi', 'headless', 'cms', 'api token', 'content'],
    recommendation: 'Revoke this Strapi API token in the Strapi admin panel.',
  },

  // ── Prismic API Token ─────────────────────────────────────────────────────────
  {
    id: 'secret.prismic.token',
    type: 'api_key',
    label: 'Prismic API Token',
    regex: /(?:prismic[_\-\s]?(?:api[_\-\s]?)?(?:token|key)|PRISMIC_API_TOKEN)['":\s=]+([a-zA-Z0-9_\-]{40,})/i,
    severity: 'high',
    confidence: 0.83,
    contextWords: ['prismic', 'cms', 'headless', 'api token', 'slice machine'],
    recommendation: 'Revoke this Prismic API token in the Prismic repository settings.',
  },

  // ══════════════════════════════════════════════════════════════════════════════
  // E-commerce
  // ══════════════════════════════════════════════════════════════════════════════

  // ── WooCommerce Consumer Key/Secret ──────────────────────────────────────────
  {
    id: 'secret.woocommerce.consumer_secret',
    type: 'api_key',
    label: 'WooCommerce Consumer Secret',
    regex: /(?:cs_[a-f0-9]{40}|woocommerce[_\-\s]?consumer[_\-\s]?secret['":\s=]+[a-zA-Z0-9_]{40,})/i,
    severity: 'critical',
    confidence: 0.90,
    contextWords: ['woocommerce', 'woo', 'wordpress', 'consumer secret', 'shop'],
    recommendation: 'Revoke this WooCommerce consumer secret in the WooCommerce REST API settings.',
  },

  // ── BigCommerce API Token ─────────────────────────────────────────────────────
  {
    id: 'secret.bigcommerce.token',
    type: 'api_key',
    label: 'BigCommerce API Token',
    regex: /(?:bigcommerce[_\-\s]?(?:api[_\-\s]?)?token|BC_AUTH_TOKEN)['":\s=]+([a-zA-Z0-9_\-]{20,})/i,
    severity: 'critical',
    confidence: 0.85,
    contextWords: ['bigcommerce', 'ecommerce', 'store', 'api token'],
    recommendation: 'Revoke this BigCommerce API token in the BigCommerce developer portal.',
  },

  // ── Magento Integration Token ─────────────────────────────────────────────────
  {
    id: 'secret.magento.token',
    type: 'api_key',
    label: 'Magento Integration Token',
    regex: /(?:magento[_\-\s]?(?:integration[_\-\s]?)?(?:access[_\-\s]?)?token|MAGENTO_ACCESS_TOKEN)['":\s=]+([a-zA-Z0-9_]{32,})/i,
    severity: 'critical',
    confidence: 0.85,
    contextWords: ['magento', 'ecommerce', 'integration', 'access token', 'adobe commerce'],
    recommendation: 'Revoke this Magento integration token in the Magento admin system integrations.',
  },

  // ══════════════════════════════════════════════════════════════════════════════
  // DNS / Domain Management
  // ══════════════════════════════════════════════════════════════════════════════

  // ── GoDaddy API Key+Secret ────────────────────────────────────────────────────
  {
    id: 'secret.godaddy.api_secret',
    type: 'api_key',
    label: 'GoDaddy API Secret',
    regex: /(?:godaddy[_\-\s]?(?:api[_\-\s]?)?secret|GODADDY_API_SECRET)['":\s=]+([a-zA-Z0-9_\-]{28,})/i,
    severity: 'critical',
    confidence: 0.87,
    contextWords: ['godaddy', 'domain', 'dns', 'api secret', 'registrar'],
    recommendation: 'Revoke this GoDaddy API secret in the GoDaddy developer portal.',
  },

  // ── Namecheap API Key ─────────────────────────────────────────────────────────
  {
    id: 'secret.namecheap.api_key',
    type: 'api_key',
    label: 'Namecheap API Key',
    regex: /(?:namecheap[_\-\s]?(?:api[_\-\s]?)?key|NAMECHEAP_API_KEY)['":\s=]+([a-zA-Z0-9]{32})/i,
    severity: 'high',
    confidence: 0.85,
    contextWords: ['namecheap', 'domain', 'dns', 'api key', 'registrar'],
    recommendation: 'Revoke this Namecheap API key in the Namecheap profile settings.',
  },

  // ── Cloudflare Zone ID ────────────────────────────────────────────────────────
  {
    id: 'secret.cloudflare.zone_id',
    type: 'api_key',
    label: 'Cloudflare Zone ID',
    regex: /(?:cloudflare[_\-\s]?zone[_\-\s]?id|CF_ZONE_ID)['":\s=]+([a-f0-9]{32})/i,
    severity: 'medium',
    confidence: 0.85,
    contextWords: ['cloudflare', 'zone id', 'dns', 'cf', 'domain'],
    recommendation: 'Zone IDs combined with API tokens give full DNS control — keep them separate.',
  },

  // ══════════════════════════════════════════════════════════════════════════════
  // Storage / CDN
  // ══════════════════════════════════════════════════════════════════════════════

  // ── Bunny CDN API Key ─────────────────────────────────────────────────────────
  {
    id: 'secret.bunny.api_key',
    type: 'api_key',
    label: 'Bunny CDN API Key',
    regex: /(?:bunny(?:cdn)?[_\-\s]?(?:api[_\-\s]?)?key|BUNNY_API_KEY)['":\s=]+([a-f0-9\-]{36,72})/i,
    severity: 'high',
    confidence: 0.85,
    contextWords: ['bunny', 'bunnycdn', 'cdn', 'api key', 'storage zone'],
    recommendation: 'Revoke this Bunny CDN API key in the Bunny.net dashboard.',
  },

  // ── Fastly API Token ──────────────────────────────────────────────────────────
  {
    id: 'secret.fastly.api_token',
    type: 'api_key',
    label: 'Fastly API Token',
    regex: /(?:fastly[_\-\s]?(?:api[_\-\s]?)?(?:token|key)|FASTLY_API_TOKEN)['":\s=]+([a-zA-Z0-9_\-]{30,})/i,
    severity: 'high',
    confidence: 0.87,
    contextWords: ['fastly', 'cdn', 'edge', 'api token', 'varnish'],
    recommendation: 'Revoke this Fastly API token in the Fastly account settings.',
  },

  // ══════════════════════════════════════════════════════════════════════════════
  // Monitoring / Observability — Additional
  // ══════════════════════════════════════════════════════════════════════════════

  // ── Splunk HEC Token ──────────────────────────────────────────────────────────
  {
    id: 'secret.splunk.hec_token',
    type: 'api_key',
    label: 'Splunk HEC Token',
    regex: /(?:splunk[_\-\s]?(?:hec[_\-\s]?)?token|SPLUNK_HEC_TOKEN)['":\s=]+([a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12})/i,
    severity: 'high',
    confidence: 0.88,
    contextWords: ['splunk', 'hec', 'http event collector', 'log', 'siem', 'token'],
    recommendation: 'Revoke this Splunk HEC token in the Splunk HTTP Event Collector settings.',
  },

  // ── Elastic Cloud API Key ─────────────────────────────────────────────────────
  {
    id: 'secret.elastic.cloud_api_key',
    type: 'api_key',
    label: 'Elastic Cloud API Key',
    regex: /(?:elastic[_\-\s]?cloud[_\-\s]?(?:api[_\-\s]?)?key|EC_API_KEY)['":\s=]+([a-zA-Z0-9_=\-]{40,})/i,
    severity: 'critical',
    confidence: 0.87,
    contextWords: ['elastic cloud', 'elasticsearch', 'ess', 'api key', 'kibana'],
    recommendation: 'Revoke this Elastic Cloud API key in the Elastic Cloud console.',
  },

  // ── InfluxDB Token ────────────────────────────────────────────────────────────
  {
    id: 'secret.influxdb.token',
    type: 'api_key',
    label: 'InfluxDB API Token',
    regex: /(?:influx(?:db)?[_\-\s]?(?:api[_\-\s]?)?token|INFLUXDB_TOKEN)['":\s=]+([a-zA-Z0-9_=\-+/]{40,})/i,
    severity: 'high',
    confidence: 0.87,
    contextWords: ['influxdb', 'influx', 'timeseries', 'metrics', 'token'],
    recommendation: 'Revoke this InfluxDB token in the InfluxDB API tokens settings.',
  },

  // ── Logz.io API Token ─────────────────────────────────────────────────────────
  {
    id: 'secret.logzio.token',
    type: 'api_key',
    label: 'Logz.io API Token',
    regex: /(?:logz(?:io)?[_\-\s]?(?:api[_\-\s]?)?token|LOGZIO_TOKEN)['":\s=]+([a-zA-Z0-9]{32})/i,
    severity: 'high',
    confidence: 0.85,
    contextWords: ['logzio', 'logz.io', 'logging', 'elk', 'api token'],
    recommendation: 'Revoke this Logz.io API token in the Logz.io account settings.',
  },

  // ── Sumo Logic Access Key ─────────────────────────────────────────────────────
  {
    id: 'secret.sumologic.access_key',
    type: 'api_key',
    label: 'Sumo Logic Access Key',
    regex: /(?:sumo[_\-\s]?logic[_\-\s]?(?:access[_\-\s]?)?(?:key|secret)|SUMO_ACCESS_KEY)['":\s=]+([a-zA-Z0-9]{14,64})/i,
    severity: 'high',
    confidence: 0.85,
    contextWords: ['sumologic', 'sumo logic', 'logging', 'siem', 'access key'],
    recommendation: 'Revoke this Sumo Logic access key in the Sumo Logic administration console.',
  },

  // ══════════════════════════════════════════════════════════════════════════════
  // Crypto / Blockchain
  // ══════════════════════════════════════════════════════════════════════════════

  // ── Infura API Key ────────────────────────────────────────────────────────────
  {
    id: 'secret.infura.api_key',
    type: 'api_key',
    label: 'Infura API Key',
    regex: /(?:infura[_\-\s]?(?:api[_\-\s]?)?(?:key|id|project[_\-\s]?id)|INFURA_(?:API_KEY|PROJECT_ID))['":\s=]+([a-f0-9]{32})/i,
    severity: 'high',
    confidence: 0.88,
    contextWords: ['infura', 'ethereum', 'web3', 'ipfs', 'api key', 'project id'],
    recommendation: 'Revoke this Infura API key in the Infura dashboard.',
  },

  // ── Alchemy API Key ───────────────────────────────────────────────────────────
  {
    id: 'secret.alchemy.api_key',
    type: 'api_key',
    label: 'Alchemy API Key',
    regex: /(?:alchemy[_\-\s]?(?:api[_\-\s]?)?key|ALCHEMY_API_KEY)['":\s=]+([a-zA-Z0-9_\-]{32,})/i,
    severity: 'high',
    confidence: 0.87,
    contextWords: ['alchemy', 'ethereum', 'web3', 'blockchain', 'nft', 'api key'],
    recommendation: 'Revoke this Alchemy API key in the Alchemy dashboard.',
  },

  // ── Etherscan API Key ─────────────────────────────────────────────────────────
  {
    id: 'secret.etherscan.api_key',
    type: 'api_key',
    label: 'Etherscan API Key',
    regex: /(?:etherscan[_\-\s]?(?:api[_\-\s]?)?key|ETHERSCAN_API_KEY)['":\s=]+([A-Z0-9]{34})/i,
    severity: 'high',
    confidence: 0.87,
    contextWords: ['etherscan', 'ethereum', 'blockchain', 'api key', 'explorer'],
    recommendation: 'Revoke this Etherscan API key in your Etherscan account.',
  },

  // ── Moralis API Key ───────────────────────────────────────────────────────────
  {
    id: 'secret.moralis.api_key',
    type: 'api_key',
    label: 'Moralis API Key',
    regex: /(?:moralis[_\-\s]?(?:api[_\-\s]?)?key|MORALIS_API_KEY)['":\s=]+([a-zA-Z0-9_\-]{40,})/i,
    severity: 'high',
    confidence: 0.85,
    contextWords: ['moralis', 'web3', 'blockchain', 'nft', 'api key'],
    recommendation: 'Revoke this Moralis API key in the Moralis admin settings.',
  },

  // ══════════════════════════════════════════════════════════════════════════════
  // Testing / QA Services
  // ══════════════════════════════════════════════════════════════════════════════

  // ── BrowserStack Credentials ──────────────────────────────────────────────────
  {
    id: 'secret.browserstack.access_key',
    type: 'api_key',
    label: 'BrowserStack Access Key',
    regex: /(?:browserstack[_\-\s]?(?:access[_\-\s]?)?key|BROWSERSTACK_ACCESS_KEY)['":\s=]+([a-zA-Z0-9]{20})/i,
    severity: 'high',
    confidence: 0.87,
    contextWords: ['browserstack', 'testing', 'selenium', 'appium', 'access key'],
    recommendation: 'Regenerate this BrowserStack access key in the BrowserStack account settings.',
  },

  // ── Sauce Labs Access Key ─────────────────────────────────────────────────────
  {
    id: 'secret.saucelabs.access_key',
    type: 'api_key',
    label: 'Sauce Labs Access Key',
    regex: /(?:sauce(?:labs)?[_\-\s]?(?:access[_\-\s]?)?key|SAUCE_ACCESS_KEY)['":\s=]+([a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12})/i,
    severity: 'high',
    confidence: 0.87,
    contextWords: ['sauce labs', 'saucelabs', 'testing', 'selenium', 'access key'],
    recommendation: 'Regenerate this Sauce Labs access key in the Sauce Labs user settings.',
  },

  // ── Percy Token ───────────────────────────────────────────────────────────────
  {
    id: 'secret.percy.token',
    type: 'api_key',
    label: 'Percy Visual Testing Token',
    regex: /(?:percy[_\-\s]?token|PERCY_TOKEN)['":\s=]+([a-zA-Z0-9_\-]{40,})/i,
    severity: 'high',
    confidence: 0.87,
    contextWords: ['percy', 'visual testing', 'screenshot', 'browserstack', 'token'],
    recommendation: 'Revoke this Percy token in the Percy project settings.',
  },

  // ── LambdaTest Credentials ────────────────────────────────────────────────────
  {
    id: 'secret.lambdatest.access_key',
    type: 'api_key',
    label: 'LambdaTest Access Key',
    regex: /(?:lambdatest[_\-\s]?(?:access[_\-\s]?)?key|LT_ACCESS_KEY)['":\s=]+([a-zA-Z0-9]{20,})/i,
    severity: 'high',
    confidence: 0.85,
    contextWords: ['lambdatest', 'testing', 'selenium', 'browser testing', 'access key'],
    recommendation: 'Regenerate this LambdaTest access key in the LambdaTest profile settings.',
  },
];
