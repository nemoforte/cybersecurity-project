// Class was shaped by the influence of several key sources including:
// "blockchain_utils" - Copyright (c) 2010 Mohsen
// https://github.com/mrtnetwork/blockchain_utils/.
//
// Permission is hereby granted, free of charge, to any person obtaining a copy of
// this software and associated documentation files (the "Software"), to deal in
// the Software without restriction, including without limitation the rights to
// use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies
// of the Software, and to permit persons to whom the Software is furnished to do
// so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS
// FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR
// COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER
// IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN
// CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
import 'dart:typed_data';

import 'package:cryptography_utils/cryptography_utils.dart';
import 'package:cryptography_utils/src/hash/sha/hash/a_hash.dart';
import 'package:cryptography_utils/src/utils/big_int_utils.dart';
import 'package:cryptography_utils/src/utils/bytes_utils.dart';

/// The `RFC6979` class implements the deterministic generation of the ephemeral key 'k' for ECDSA signatures as outlined in RFC 6979.
/// https://www.rfc-editor.org/rfc/rfc6979.html#section-3.2
class DynamicRFC6979 {
  late final AHash _hashFunction;

  late final List<int> _m;
  late final BigInt _n;
  late final BigInt _d;

  late final int _qlen; // bits in n
  late final int _rolen; // bytes for n = ceil(qlen/8)
  late final int _hLen; // digest length in bytes

  late List<int> _hmacK;
  late List<int> _hmacV;

  DynamicRFC6979({
    required List<int> m,
    required BigInt n,
    required BigInt d,
    required AHash hashFunction,
  }) {
    _m = m;
    _n = n;
    _d = d;

    _hashFunction = hashFunction;

    _qlen = _n.bitLength;
    _rolen = (_qlen + 7) ~/ 8;

    _hLen = _hashFunction.convert(const <int>[]).byteList.length;

    _hmacK = List<int>.filled(_hLen, 0);
    _hmacV = List<int>.filled(_hLen, 0);

    _init();
  }

  BigInt _bits2int(Uint8List b) {
    BigInt v = BigIntUtils.decode(b);
    int blen = b.length * 8;
    if (blen > _qlen) {
      v = v >> (blen - _qlen);
    }
    return v;
  }

  BigInt generateNextK() {
    int tLength = _rolen;

    while (true) {
      Uint8List t = Uint8List(0);

      while (t.length < tLength) {
        _hmacV = HMAC(hash: _hashFunction, key: _hmacK).process(_hmacV);
        t = Uint8List.fromList(<int>[...t, ..._hmacV]);
      }

      BigInt secret = _bits2int(t);

      if (secret >= BigInt.one && secret < _n) {
        return secret;
      }

      _hmacK = HMAC(hash: _hashFunction, key: _hmacK).process(<int>[..._hmacV, 0x00]);
      _hmacV = HMAC(hash: _hashFunction, key: _hmacK).process(_hmacV);
    }
  }

  void _init() {
    _hmacK.fillRange(0, _hLen, 0x00);
    _hmacV.fillRange(0, _hLen, 0x01);

    Uint8List entropy = Uint8List.fromList(BigIntUtils.changeToBytes(_d, length: _rolen));

    Uint8List nonce = BytesUtils.changeToOctetsWithOrderPadding(_m, _n);

    List<List<int>> bx = <List<int>>[entropy, nonce, <int>[]];

    _hmacK = HMAC(hash: _hashFunction, key: _hmacK).processChunks(<List<int>>[
      <int>[..._hmacV, 0x00],
      ...bx
    ]);
    _hmacV = HMAC(hash: _hashFunction, key: _hmacK).process(_hmacV);

    _hmacK = HMAC(hash: _hashFunction, key: _hmacK).processChunks(<List<int>>[
      <int>[..._hmacV, 0x01],
      ...bx
    ]);
    _hmacV = HMAC(hash: _hashFunction, key: _hmacK).process(_hmacV);
  }
}
