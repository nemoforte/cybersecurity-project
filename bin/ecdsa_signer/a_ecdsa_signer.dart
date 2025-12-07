// Class was shaped by the influence of several key sources including:
// "pointycastle" - Copyright (c) 2000 - 2019 The Legion of the Bouncy Castle Inc. (https://www.bouncycastle.org)
// https://github.com/bcgit/pc-dart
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

/// This class implements the functionality necessary to generate and verify digital signatures using
/// the ECDSA algorithm, a cryptographic algorithm used for creating a digital signature of data
/// which can then be verified by others with the signer's public key.
abstract class AECDSASigner {
  /// The hash function used for generating the message digest.
  final AHash hashFunction;

  /// The ECDSA private key used for signing the message.
  final ECPrivateKey ecPrivateKey;

  AECDSASigner({
    required this.hashFunction,
    required this.ecPrivateKey,
  });

  /// Generates a deterministic signature for a given message using [ECPrivateKey].
  /// Uses RFC6979 for 'k' ephemeral key generation to mitigate certain vulnerabilities associated with random 'k' generation.
  ECSignature sign(Uint8List message);
}
