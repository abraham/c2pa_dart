import 'dart:typed_data';

import 'package:brotli/brotli.dart' as brotli;

import 'errors.dart';

/// Decodes one Brotli stream with a mandatory output-size limit.
///
/// The decoder rejects a meta-block whose declared length would exceed
/// [maxOutputBytes] before decompressing it, so oversized output is never
/// accumulated.
Uint8List decodeBrotli(List<int> input, {required int maxOutputBytes}) {
  if (maxOutputBytes < 0) {
    throw const BrotliDecodingException(
      BrotliDecodingErrorCode.invalidLimit,
      'maxOutputBytes must not be negative',
    );
  }
  if (input.any((byte) => byte < 0 || byte > 0xff)) {
    throw const BrotliDecodingException(
      BrotliDecodingErrorCode.malformed,
      'Brotli input contains a value outside the byte range',
    );
  }
  try {
    return brotli.BrotliCodec(maxDecodedLength: maxOutputBytes).decode(input);
  } on brotli.BrotliLimitException catch (error) {
    throw BrotliDecodingException(
      BrotliDecodingErrorCode.outputLimitExceeded,
      error.message,
    );
  } on brotli.BrotliException catch (error) {
    throw BrotliDecodingException(
      error.message == 'Truncated input'
          ? BrotliDecodingErrorCode.truncated
          : BrotliDecodingErrorCode.malformed,
      error.message,
    );
  } on RangeError catch (error) {
    throw BrotliDecodingException(
      BrotliDecodingErrorCode.malformed,
      'Malformed Brotli stream: $error',
    );
  }
}
