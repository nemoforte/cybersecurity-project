import 'dart:typed_data';

import 'package:cryptography_utils/cryptography_utils.dart';
import 'package:cryptography_utils/src/utils/big_int_utils.dart';

import 'a_ecdsa_signer.dart';

class CorruptedECDSASigner extends AECDSASigner {
  CorruptedECDSASigner({required super.hashFunction, required super.ecPrivateKey});

  @override
  ECSignature sign(Uint8List message) {
    BigInt n = ecPrivateKey.G.n;
    BigInt e = BigIntUtils.decodeWithSign(1, message, bitLength: n.bitLength);
    BigInt r;
    BigInt s;

    do {
      BigInt? k;
      do {
        k = BigInt.from(4242424242424242); // constant k
        ECPoint p = ecPrivateKey.G * k;
        r = p.affineX % n;
      } while (r == BigInt.zero);
      s = (k.modInverse(n) * (e + (ecPrivateKey.d * r) % n)) % n;
    } while (s == BigInt.zero);

    return ECSignature(r: r, s: s, ecCurve: ecPrivateKey.G.curve);
  }
}
