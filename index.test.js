var jwt = require('./index.js');
var passed = 0, failed = 0, tests = [];

function test(name, fn) {
    try { fn(); passed++; tests.push({ name, status: 'PASS' }); }
    catch (e) { failed++; tests.push({ name, status: 'FAIL', message: e.message }); }
}
function assertEqual(a, b) { if (a !== b) throw new Error('Expected ' + JSON.stringify(b) + ' got ' + JSON.stringify(a)); }

// Test token — HS256, sub=1234567890, name=John Doe, iat=1516239022, exp=1801000000
var TEST_TOKEN = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyLCJleHAiOjE4MDEwMDAwMDB9.qHqXq9jV_Dc6K4mC-xk6H8R8_QLoFnKjO1bxHHX2XnE';

// Decode
test('decode: valid token', function() {
    var r = jwt.decode(TEST_TOKEN);
    assertEqual(r.header.alg, 'HS256');
    assertEqual(r.payload.sub, '1234567890');
    assertEqual(r.payload.name, 'John Doe');
    if (r.signature.length < 40) throw new Error('Signature too short');
});

test('decode: expiry check', function() {
    var r = jwt.decode(TEST_TOKEN);
    assertEqual(r.valid, true); // exp=1801000000 is far future
});

test('decode: expired token', function() {
    // Create a token payload with past exp
    var payload = btoa(JSON.stringify({sub:'test',exp:1}));
    var fake = 'eyJhbGciOiJIUzI1NiJ9.' + payload + '.sig';
    var r = jwt.decode(fake);
    assertEqual(r.valid, false);
    if (!r.expired) throw new Error('Should be expired');
});

test('decode: malformed token', function() {
    var r = jwt.decode('not.a.jwt.token.with.four');
    if (r.error === null) throw new Error('Should have error for 4-part token');
});

test('decode: null input', function() {
    var r = jwt.decode(null);
    if (r.error === null) throw new Error('Should have error for null');
});

test('decode: empty string', function() {
    var r = jwt.decode('');
    if (r.error === null) throw new Error('Should have error for empty');
});

// Base64URL roundtrip
test('base64URLDecode: roundtrip', function() {
    var original = '{"sub":"123"}';
    var encoded = btoa(original).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    var decoded = jwt.base64URLDecode(encoded);
    assertEqual(decoded, original);
});

// Timestamp formatting
test('formatTimestamp', function() {
    var s = jwt.formatTimestamp(1516239022);
    if (s.indexOf('2018') === -1) throw new Error('Expected 2018 in timestamp, got ' + s);
    if (s.indexOf('UTC') === -1) throw new Error('Expected UTC suffix');
});

// Claim labels
test('claimLabel: known', function() { assertEqual(jwt.claimLabel('iss'), 'Issuer'); });
test('claimLabel: unknown', function() { assertEqual(jwt.claimLabel('custom_key'), 'custom_key'); });

// formatJSON
test('formatJSON', function() {
    var s = jwt.formatJSON({a:1});
    if (s.indexOf('"a"') === -1) throw new Error('Expected JSON formatting');
});

// API presence
test('API: VERSION', function() { if (!jwt.VERSION) throw new Error('Missing VERSION'); });
test('API: CLAIM_LABELS', function() { if (Object.keys(jwt.CLAIM_LABELS).length < 5) throw new Error('Missing claim labels'); });

console.log('\n═══ jwt-decode-zero Test Results ═══');
for (var i = 0; i < tests.length; i++) {
    var t = tests[i];
    console.log('  ' + (t.status === 'PASS' ? '\x1b[32m✓\x1b[0m' : '\x1b[31m✕\x1b[0m') + ' ' + t.name);
    if (t.message) console.log('    \x1b[31m→ ' + t.message + '\x1b[0m');
}
console.log('\n──────────────────────────────────');
console.log('\x1b[32m' + passed + ' passed\x1b[0m, \x1b[31m' + failed + ' failed\x1b[0m, ' + tests.length + ' total');
process.exit(failed > 0 ? 1 : 0);
