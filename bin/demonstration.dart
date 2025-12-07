import 'dart:typed_data';

import 'package:cryptography_utils/cryptography_utils.dart';
import 'package:cryptography_utils/src/utils/big_int_utils.dart';

import 'ecdsa_signer/correct_ecdsa_signer.dart';
import 'ecdsa_signer/corrupted_ecdsa_signer.dart';

void main() {
  ECCurve secp160r1Curve = ECCurve(
    a: BigInt.parse('ffffffffffffffffffffffffffffffff7ffffffc', radix: 16),
    b: BigInt.parse('1c97befc54bd7a8b65acf89f81d4d4adc565fa45', radix: 16),
    h: BigInt.one,
    p: BigInt.parse('ffffffffffffffffffffffffffffffff7fffffff', radix: 16),
  );

  ECPoint secp160r1GeneratorPoint = ECPoint(
    curve: secp160r1Curve,
    n: BigInt.parse('0100000000000000000001f4c8f927aed3ca752257', radix: 16),
    x: BigInt.parse('4a96b5688ef573284664698968c38bb913cbfc82', radix: 16),
    y: BigInt.parse('23a628553168947d59dcc912042351377ac5fb32', radix: 16),
    z: BigInt.one,
  );
  BigInt d = BigInt.parse('C5B2BFA1A413DD16F26D31C0F2ED4720DCFB0670', radix: 16);

  ECPrivateKey sonyPrivateKey = ECPrivateKey(secp160r1GeneratorPoint, d);

  _checkRange(d, secp160r1GeneratorPoint.n);
  _checkGeneratorPointOnCurve(curve: secp160r1Curve, G: secp160r1GeneratorPoint);
  _checkGeneratorOrderWithoutInfinity(G: secp160r1GeneratorPoint);

  Uint8List msg1 = Uint8List.fromList('demo-message-1'.codeUnits);
  Uint8List msg2 = Uint8List.fromList('demo-message-2'.codeUnits);

  Sha256 sha256 = Sha256();
  // CorrectECDSASigner ecdsaSigner = CorrectECDSASigner(hashFunction: sha256, ecPrivateKey: sonyPrivateKey);
  CorruptedECDSASigner ecdsaSigner = CorruptedECDSASigner(hashFunction: sha256, ecPrivateKey: sonyPrivateKey);

  ECSignature ecSignature1 = ecdsaSigner.sign(msg1);
  ECSignature ecSignature2 = ecdsaSigner.sign(msg2);

  BigInt r = ecSignature1.r;
  BigInt s1 = ecSignature1.s;
  BigInt s2 = ecSignature2.s;

  BigInt n = sonyPrivateKey.G.n;
  BigInt e1 = BigIntUtils.decodeWithSign(1, msg1, bitLength: n.bitLength);
  BigInt e2 = BigIntUtils.decodeWithSign(1, msg2, bitLength: n.bitLength);

  BigInt kRec = _recoverKFromNonceReuse(n: n, s1: s1, s2: s2, e1: e1, e2: e2);
  BigInt dRec = _recoverDFromNonceReuse(n: n, r: r, s1: s1, e1: e1, k: kRec);

  print('r powtórzone? ${ecSignature1.r == ecSignature2.r}');
  print('k odzyskany: $kRec');
  print('d odzyskany: $dRec');
  print('d oryginalny: $d');
  print('czy udało się złamać? ${dRec == d}');
}

void _checkRange(BigInt d, BigInt n) {
  if (d <= BigInt.zero || d >= n) {
    throw StateError('Niepoprawny d: musi być 1..n-1');
  }
}

void _checkGeneratorPointOnCurve({required ECCurve curve, required ECPoint G}) {
  BigInt mod(BigInt x, BigInt p) => (x % p + p) % p;

  final BigInt p = curve.p;
  final BigInt x = G.x;
  final BigInt y = G.y;

  final BigInt left = mod(y * y, p);
  final BigInt right = mod(x.modPow(BigInt.from(3), p) + curve.a * x + curve.b, p);

  if (left != right) {
    throw StateError('Generator G nie leży na krzywej.');
  }
}

bool _sameAffine(ECPoint a, ECPoint b) =>
    a.affineX == b.affineX && a.affineY == b.affineY;

void _checkGeneratorOrderWithoutInfinity({required ECPoint G, int trials = 8}) {
  BigInt n = G.n;

  for (int i = 1; i <= trials; i++) {
    BigInt k = BigInt.from(i * 1234567);
    ECPoint p1 = G * k;
    ECPoint p2 = G * (k + n);

    if (!_sameAffine(p1, p2)) {
      throw StateError('G.n nie wygląda na rząd generatora (k+n)G != kG dla k=$k');
    }
  }
}

BigInt _mod(BigInt a, BigInt n) {
  BigInt r = a % n;
  return r >= BigInt.zero ? r : r + n;
}

BigInt _recoverKFromNonceReuse({
  required BigInt n,
  required BigInt s1,
  required BigInt s2,
  required BigInt e1,
  required BigInt e2,
}) {
  // k = (e1 - e2) * (s1 - s2)^-1 mod n
  return _mod((e1 - e2) * (s1 - s2).modInverse(n), n);
}

BigInt _recoverDFromNonceReuse({
  required BigInt n,
  required BigInt r,
  required BigInt s1,
  required BigInt e1,
  required BigInt k,
}) {
  // d = (s1*k - e1) * r^-1 mod n
  return _mod((s1 * k - e1) * r.modInverse(n), n);
}