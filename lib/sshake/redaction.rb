# frozen_string_literal: true

require 'sshake/text'

module SSHake
  # Replaces secret values in strings that sshake logs, raises or records.
  module Redaction

    FILTERED = '[FILTERED]'

    # Encodings whose text starts with a byte order mark, which gives the
    # encoding of the rest
    BOM_ENCODINGS = {
      Encoding::UTF_16 => [Encoding::UTF_16BE, Encoding::UTF_16LE],
      Encoding::UTF_32 => [Encoding::UTF_32BE, Encoding::UTF_32LE]
    }.freeze
    private_constant :BOM_ENCODINGS

    class << self

      # Turn the given values into a list of secrets, ignoring nil and blank
      # values so that an unset secret doesn't redact everything.
      #
      # @param [Object, Array<Object>, nil] values
      # @return [Array<String>]
      def normalize(values)
        Array(values).compact.map(&:to_s).reject(&:empty?).uniq
      end

      # Return a copy of value with every secret replaced by FILTERED. Values
      # that aren't Strings are returned as they are. The given value is never
      # modified, and a String value always gives a new String. No value or
      # secret, whatever its encoding or however invalid, can raise.
      #
      # SSHake converts what it logs and raises to UTF-8, which can turn bytes
      # that match no secret into one, such as when a UTF-8 secret is in an
      # ISO-8859-1 command. Text in another encoding is therefore converted
      # first, and returned as UTF-8. Anything else is matched on its bytes and
      # keeps them, labelled UTF-8 unless it is binary, so nothing converts it
      # again.
      #
      # @param [Object] value
      # @param [Array<String>] secrets
      # @return [Object]
      def redact(value, secrets)
        return value unless value.is_a?(String)

        source = without_bom(value)
        secrets = byte_forms(secrets, source.encoding)
        return value.dup if secrets.empty?

        text = redact_text(source, secrets) unless [Encoding::BINARY, Encoding::UTF_8].include?(source.encoding)
        return text if text

        encoding = value.encoding == Encoding::BINARY ? Encoding::BINARY : Encoding::UTF_8
        value.b.gsub(pattern_for(secrets), FILTERED).force_encoding(encoding)
      end

      private

      # Part of a value with a byte order mark can't be converted by itself, so
      # give the text after the mark the encoding that the mark stands for.
      def without_bom(value)
        BOM_ENCODINGS.fetch(value.encoding, []).each do |encoding|
          bom = "\uFEFF".encode(encoding).b
          next unless value.b.start_with?(bom)

          return value.byteslice(bom.bytesize..-1).force_encoding(encoding)
        end
        value
      end

      # Redact text in another encoding and convert it to UTF-8, or return nil if
      # it isn't valid in that encoding with or without the secrets.
      #
      # Part of a secret can be converted together with the character next to
      # it, such as when UTF-8 bytes are labelled GBK, and then no longer
      # matches. Every secret stays whole if converting the matches and the text
      # between them separately gives the same text. Otherwise the matches are
      # replaced in the original bytes, and only the text between them is
      # converted.
      def redact_text(value, secrets)
        pattern = pattern_for(secrets)
        between = value.b.split(pattern, -1).each { |part| part.force_encoding(value.encoding) }
        matches = value.b.scan(pattern).each { |match| match.force_encoding(value.encoding) }
        converted = between.map { |part| Text.transcode(part) }
        text = Text.transcode(value)
        return nil unless text || converted.all?

        text_pattern = pattern_for(text_forms(secrets, value.encoding))
        whole = converted.zip(matches.map { |match| Text.transcode(match) }).join
        return text.gsub(text_pattern, FILTERED) if whole == text

        between.map { |part| convert_part(part).gsub(text_pattern, FILTERED) }.join(FILTERED)
      end

      # Text next to a secret that isn't valid in its encoding by itself is
      # UTF-8 with the wrong label, or has lost part of a character to the match.
      def convert_part(part)
        utf8 = part.dup.force_encoding(Encoding::UTF_8)
        Text.transcode(part) || (utf8 if utf8.valid_encoding?) ||
          part.encode(Encoding::UTF_8, invalid: :replace, undef: :replace)
      end

      # A single pattern, longest first, so a replacement is never scanned
      # again within one pass and a secret containing another is replaced
      # whole. Redacting an already redacted value again can only replace
      # more, so it never reveals a secret.
      def pattern_for(forms)
        Regexp.union(forms.uniq.sort_by { |s| -s.bytesize })
      end

      # The bytes the secrets can have in a value with the given encoding: their
      # own, and those of their text in UTF-8 and in that encoding. Each one's
      # "\r"-stripped form is included as sshake strips "\r" from stderr. They
      # are binary so that no String operation depends on their encoding.
      def byte_forms(secrets, encoding)
        forms = normalize(secrets).flat_map do |secret|
          text = Text.utf8(secret)
          texts = [text, text.delete("\r")]
          [secret.b, secret.b.delete("\r"), *texts, *texts.map { |t| encode(t, encoding) }]
        end
        forms.compact.map(&:b).reject(&:empty?)
      end

      # The text the given bytes can be in a value converted from the given
      # encoding to UTF-8. All of it is valid UTF-8, so it can't match part of
      # a character. Bytes that aren't text in that encoding are left out, as
      # nothing but U+FFFD would match any other such bytes. The value has lost
      # its byte order mark, so a secret that starts with one is also matched
      # without it.
      def text_forms(forms, encoding)
        texts = forms.flat_map do |bytes|
          utf8 = bytes.dup.force_encoding(Encoding::UTF_8)
          converted = Text.transcode(bytes.dup.force_encoding(encoding))
          [(utf8 if utf8.valid_encoding?), (converted unless converted&.delete("\uFFFD")&.empty?)]
        end
        texts.compact.flat_map { |text| [text, text.delete_prefix("\uFEFF")] }.reject(&:empty?)
      end

      def encode(text, encoding)
        text.encode(encoding)
      rescue EncodingError
        # The encoding can't represent the text, or has no converter
        nil
      end

    end

  end
end
