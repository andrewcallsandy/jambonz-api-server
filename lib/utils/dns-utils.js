const {v4: uuid} = require('uuid');
const {promisePool} = require('../db');
const {DbErrorBadRequest} = require('./errors');

const cloudflareEnabled = () => Boolean(process.env.CLOUDFLARE_API_TOKEN);

async function cloudflare(method, path, body) {
  const token = process.env.CLOUDFLARE_API_TOKEN;
  if (!token) throw new Error('missing CLOUDFLARE_API_TOKEN for DNS operations');

  const baseUrl = process.env.CLOUDFLARE_BASE_URL || 'https://api.cloudflare.com/client/v4';
  const response = await fetch(`${baseUrl.replace(/\/$/, '')}${path}`, {
    method,
    headers: {'Authorization': `Bearer ${token}`, 'Content-Type': 'application/json'},
    body: body && JSON.stringify(body),
    signal: AbortSignal.timeout(10000),
  });
  const data = await response.json();
  if (response.ok && data.success) return data.result;

  const error = new Error(`Cloudflare DNS request failed (${method} ${response.status})`);
  error.codes = (data.errors || []).map(({code}) => code);
  throw error;
}

function parseSipRealm(realm) {
  const name = realm.toLowerCase();
  const labels = name.split('.');
  if (name.length > 253 || labels.length < 3 ||
    labels.some((label) => !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))) {
    throw new DbErrorBadRequest(`invalid sip_realm: ${realm}`);
  }
  return name;
}

async function findZone(name) {
  const labels = name.split('.');
  for (let index = 0; index < labels.length - 1; index++) {
    const candidate = labels.slice(index).join('.');
    const zones = await cloudflare('GET', `/zones?name=${encodeURIComponent(candidate)}`);
    const zone = zones.find((zone) => zone.name === candidate);
    if (zone) return zone.id;
  }
  throw new Error(`Cloudflare zone not found for ${name}`);
}

async function createRecord(path, record) {
  try {
    return await cloudflare('POST', path, record);
  } catch (err) {
    if (!err.codes?.includes(81058)) throw err;
    const filter = new URLSearchParams({type: record.type, 'name.exact': record.name});
    const records = await cloudflare('GET', `${path}?${filter}`);
    const existing = records.find((entry) => {
      if (entry.name !== record.name || entry.type !== record.type) return false;
      if (record.type === 'A') return entry.content === record.content && entry.proxied === false;
      return Object.keys(record.data).every((key) => entry.data?.[key] === record.data[key]);
    });
    if (!existing) throw err;
    return existing;
  }
}

async function deleteRecord({zone_id, record_id}) {
  if (!zone_id) return; // Numeric DNSMadeEasy IDs have no corresponding Cloudflare record ID.
  try {
    await cloudflare('DELETE', `/zones/${zone_id}/dns_records/${record_id}`);
  } catch (err) {
    if (!err.codes?.includes(81044)) throw err; // The record is already absent.
  }
}

async function reconcileSipRealmDns(connection, accountSid, name) {
  const [previous] = await connection.execute(
    'SELECT dns_record_sid, record_id, zone_id FROM dns_records WHERE account_sid = ?', [accountSid]);
  const [sbcs] = await connection.query('SELECT ipv4 from sbc_addresses');
  if (!sbcs.length) throw new Error('no SBC addresses provisioned in the database');
  const ips = [...new Set(sbcs.map(({ipv4}) => ipv4))];
  const zoneId = await findZone(name);
  const path = `/zones/${zoneId}/dns_records`;
  const desired = ips.map((content) => ({type: 'A', name, content, ttl: 3600, proxied: false}));
  desired.push({
    type: 'SRV',
    name: `_sip._udp.${name}`,
    data: {priority: 10, weight: 100, port: 5060, target: name},
    ttl: 3600,
  });

  const currentIds = new Set();
  for (const record of desired) {
    const {id, type} = await createRecord(path, record);
    currentIds.add(id);
    if (previous.some((old) => old.zone_id === zoneId && old.record_id === id)) continue;
    await connection.execute(
      'INSERT INTO dns_records (dns_record_sid, account_sid, record_type, record_id, zone_id) VALUES (?, ?, ?, ?, ?)',
      [uuid(), accountSid, type, id, zoneId]);
  }

  for (const old of previous) {
    if (old.zone_id === zoneId && currentIds.has(old.record_id)) continue;
    await deleteRecord(old);
    await connection.execute('DELETE FROM dns_records WHERE dns_record_sid = ?', [old.dns_record_sid]);
  }
}

async function withAccountLock(accountSid, callback) {
  const connection = await promisePool.getConnection();
  try {
    await connection.beginTransaction();
    const [[account]] = await connection.execute(
      'SELECT sip_realm FROM accounts WHERE account_sid = ? FOR UPDATE', [accountSid]);
    const result = await callback(connection, account);
    await connection.commit();
    return result;
  } catch (err) {
    await connection.rollback();
    throw err;
  } finally {
    connection.release();
  }
}

async function provisionSipRealmDns(accountSid, realm) {
  if (!realm || !cloudflareEnabled()) return;
  const name = parseSipRealm(realm);
  await withAccountLock(accountSid, async(connection, account) => {
    if (account?.sip_realm === name) await reconcileSipRealmDns(connection, accountSid, name);
  });
}

async function setSipRealm(accountSid, realm, skipDns) {
  const name = parseSipRealm(realm);
  await withAccountLock(accountSid, async(connection, account) => {
    if (!account) throw new DbErrorBadRequest('account not found');
    if (!skipDns && (process.env.NODE_ENV !== 'test' || cloudflareEnabled())) {
      await reconcileSipRealmDns(connection, accountSid, name);
    }
    await connection.execute('UPDATE accounts SET sip_realm = ? WHERE account_sid = ?', [name, accountSid]);
  });
}

async function adoptSipRealmDns(accountSid, realm, zoneId, dryRun) {
  const name = parseSipRealm(realm);
  return withAccountLock(accountSid, async(connection, account) => {
    if (account?.sip_realm !== name) throw new Error('SIP realm changed during adoption');
    const [legacy] = await connection.execute(
      'SELECT dns_record_sid, record_type FROM dns_records WHERE account_sid = ? AND zone_id IS NULL',
      [accountSid]);
    if (!legacy.length) return false;

    const query = (type, fqdn) => {
      const filter = new URLSearchParams({type, 'name.exact': fqdn});
      return cloudflare('GET', `/zones/${zoneId}/dns_records?${filter}`);
    };
    const [addresses, services] = await Promise.all([query('A', name), query('SRV', `_sip._udp.${name}`)]);
    const addressRows = legacy.filter(({record_type}) => record_type === 'A');
    const serviceRows = legacy.filter(({record_type}) => record_type === 'SRV');
    if (!addresses.length || addresses.length !== addressRows.length || services.length !== 1 ||
      serviceRows.length !== 1 || addressRows.length + serviceRows.length !== legacy.length ||
      addresses.some(({proxied}) => proxied) ||
      services[0].data?.target?.replace(/\.$/, '').toLowerCase() !== name) {
      throw new Error('Cloudflare A and SRV records do not match the existing SIP realm');
    }
    if (!dryRun) {
      const records = [...addresses, ...services];
      for (const [index, row] of [...addressRows, ...serviceRows].entries()) {
        await connection.execute('UPDATE dns_records SET record_id = ?, zone_id = ? WHERE dns_record_sid = ?',
          [records[index].id, zoneId, row.dns_record_sid]);
      }
    }
    return true;
  });
}

async function removeSipRealmDns(connection, accountSid) {
  const [records] = await connection.execute(
    'SELECT record_id, zone_id FROM dns_records WHERE account_sid = ?', [accountSid]);
  for (const record of records) await deleteRecord(record);
  await connection.execute('DELETE FROM dns_records WHERE account_sid = ?', [accountSid]);
}

module.exports = {provisionSipRealmDns, setSipRealm, removeSipRealmDns, withAccountLock, findZone, adoptSipRealmDns};
