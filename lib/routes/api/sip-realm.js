const router = require('express').Router();
const {setSipRealm} = require('../../utils/dns-utils');
const {parseAccountSid} = require('./utils');
const sysError = require('../error');

router.post('/:sip_realm', async(req, res) => {
  console.log('SIP REALM POST ROUTE HIT with sip_realm:', req.params.sip_realm);
  const logger = req.app.locals.logger;
  // For admin users, use the account_sid from the URL, otherwise use the user's account_sid
  let account_sid;
  try {
    console.log('req.user.hasScope("admin"):', req.user.hasScope('admin'));
    console.log('req.originalUrl:', req.originalUrl);
    // Always try to parse from URL first, then fall back to user account_sid
    account_sid = parseAccountSid(req) || req.user.account_sid;
    console.log('Parsed account_sid:', account_sid);
    if (!account_sid) {
      console.log('Account SID is null or empty');
      return res.status(400).json({msg: 'Account ID is required'});
    }
  } catch (error) {
    console.log('Error parsing account_sid:', error.message);
    return res.status(400).json({msg: 'Invalid account ID'});
  }
  const sip_realm = req.params.sip_realm;
  const skipDns = req.query.skip_dns === 'true';
  logger.info({account_sid, sip_realm, skipDns, hasAdminScope: req.user.hasScope('admin')},
    'Processing SIP realm request');
  try {
    await setSipRealm(account_sid, sip_realm, skipDns);
    res.sendStatus(204);
  } catch (err) {
    sysError(logger, res, err);
  }
});

module.exports = router;
