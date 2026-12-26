const test = require('node:test');
const assert = require('node:assert/strict');

const { parsePaymentEmail } = require('../services/paymentParser');
const { buildUpiUri } = require('../services/qrHelper');
const { signToken, verifyToken } = require('../services/auth');
const store = require('../services/store');

test('parsePaymentEmail extracts amount, sender, UTR, and txnId for credit emails', () => {
  const result = parsePaymentEmail(
    'You received ₹199.01 in your account',
    'Hey Merchant, You have successfully received ₹199.01 from RAHUL SHARMA at 12:00 PM. UTR: 412345678901. Transaction ID FMPIB1234567890',
    '',
    '2026-12-26T10:00:00Z',
    42
  );

  assert.ok(result);
  assert.equal(result.amount, 199.01);
  assert.equal(result.senderName, 'RAHUL SHARMA');
  assert.equal(result.utr, '412345678901');
  assert.equal(result.txnId, 'FMPIB1234567890');
  assert.equal(result.uid, 42);
});

test('parsePaymentEmail ignores debit alerts', () => {
  const result = parsePaymentEmail(
    'Debit alert',
    'Rs. 500 has been debited from your account for payment to Store.',
    '',
    new Date(),
    99
  );
  assert.equal(result, null);
});

test('buildUpiUri keeps raw @ in pa and includes mode=00', () => {
  const uri = buildUpiUri({
    upiId: 'merchant@upi',
    payeeName: 'Test Store & Co',
    amount: 49.05,
    note: 'Order 123',
    orderId: 'PAY-123-456'
  });

  assert.ok(uri.startsWith('upi://pay?pa=merchant@upi&'));
  assert.ok(uri.includes('am=49.05'));
  assert.ok(uri.includes('tr=PAY-123-456'));
  assert.ok(uri.includes('mode=00'));
});

test('store password hashing and sanitization work securely', () => {
  const hash = store.hashPassword('s3cr3t-pass');
  assert.notEqual(hash, 's3cr3t-pass');
  assert.equal(store.verifyPassword('s3cr3t-pass', hash), true);
  assert.equal(store.verifyPassword('wrong-pass', hash), false);

  const sanitized = store.sanitizeMerchant({
    id: 'm1',
    email: 'test@example.com',
    password: hash,
    gmailAppPass: 'abcd efgh ijkl mnop',
    businessName: 'Test Biz'
  });
  assert.equal('password' in sanitized, false);
  assert.equal('gmailAppPass' in sanitized, false);
  assert.equal(sanitized.hasGmailAppPass, true);
});

test('auth signToken and verifyToken round-trip and reject tampering', () => {
  const token = signToken({ merchantId: 'merch_test' }, 60);
  const payload = verifyToken(token);
  assert.equal(payload.merchantId, 'merch_test');

  const tampered = `${token.slice(0, -1)}x`;
  assert.equal(verifyToken(tampered), null);

  const expired = signToken({ merchantId: 'merch_test' }, -10);
  assert.equal(verifyToken(expired), null);
});
