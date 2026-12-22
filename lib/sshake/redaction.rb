# frozen_string_literal: true

require 'sshake/text'

module SSHake
  # Replaces secret values in strings that sshake logs, raises or records.
  module Redaction # rubocop:disable Metrics/ModuleLength

    FILTERED = '[FILTERED]'

    BOM = "\uFEFF"
    private_constant :BOM

    # Encodings whose text starts with a byte order mark, which gives the
    # encoding of the rest
    BOM_ENCODINGS = {
      Encoding::UTF_16 => [Encoding::UTF_16BE, Encoding::UTF_16LE],
      Encoding::UTF_32 => [Encoding::UTF_32BE, Encoding::UTF_32LE]
    }.freeze
    private_constant :BOM_ENCODINGS

    # More bytes than a character has in any encoding, with room for an accent
    # or escape sequence that is converted with it
    MAX_CHARACTER_SIZE = 8
    private_constant :MAX_CHARACTER_SIZE

    class << self

      # Turn the given values into a list of secrets, ignoring nil and blank
      # values so that an unset secret doesn't redact everything.
      #
      # @param [Object, Array<Object>, nil] values
      # @return [Array<String>]
      def normalize(values)
        Array(values).compact.map(&:to_s).reject(&:empty?).uniq
      end

      # Return a copy of value with every secret replaced by FILTERED. Secrets
      # that overlap are replaced together, by a single FILTERED. Values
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

        source = resolve_bom(value)
        secrets = byte_forms(secrets, source.encoding)
        return value.dup if secrets.empty?

        text = redact_text(source, secrets) unless [Encoding::BINARY, Encoding::UTF_8].include?(source.encoding)
        return source.equal?(value) ? text : text.delete_prefix(BOM) if text

        encoding = value.encoding == Encoding::BINARY ? Encoding::BINARY : Encoding::UTF_8
        bytes = value.b
        filter(bytes, spans(bytes, secrets)).force_encoding(encoding)
      end

      private

      # Part of a value with a byte order mark can't be converted by itself, so
      # give the value the encoding that its mark stands for. The mark is kept,
      # as a secret can include it.
      def resolve_bom(value)
        encoding = BOM_ENCODINGS.fetch(value.encoding, []).find { |e| value.b.start_with?(BOM.encode(e).b) }
        encoding ? value.dup.force_encoding(encoding) : value
      end

      # Redact text in another encoding and convert it to UTF-8, or return nil if
      # it isn't valid in that encoding with or without the secrets.
      #
      # Part of a secret can be converted together with the character next to
      # it, such as when UTF-8 bytes are labelled GBK, and then no longer
      # matches. The matches and the text between them are therefore converted
      # separately, which gives the same text when every secret stays whole.
      #
      # A secret that overlaps a match starts inside it, as the pattern would
      # have matched one that starts before it, so it can only add the start of
      # the text after the match to what is hidden. Splitting the value there
      # instead could cut a character that is part of another secret.
      def redact_text(value, secrets)
        bytes = value.b
        pattern = pattern_for(secrets)
        between = bytes.split(pattern, -1).each { |part| part.force_encoding(value.encoding) }
        matches = bytes.scan(pattern).each { |match| match.force_encoding(value.encoding) }
        return nil unless Text.transcode(value) || between.all? { |part| Text.transcode(part) }

        # Splitting an empty value gives no parts
        before = between.shift.to_s
        position = before.bytesize
        text = convert_part(before).b
        source_spans = spans(bytes, secrets)
        hidden = []
        span_end = 0
        matches.zip(between) do |match, after|
          if position >= span_end
            span_end = source_spans.shift.last
            hidden << [text.bytesize, nil]
          end
          text << convert_part(match).b
          position += match.bytesize
          converted = convert_part(after)
          covered = (span_end - position).clamp(0, after.bytesize)
          hidden.last[1] = text.bytesize + converted_size(after, converted, covered)
          text << converted.b
          position += after.bytesize
        end

        filter(text, merge(hidden + spans(text, text_forms(secrets, value.encoding)))).force_encoding(Encoding::UTF_8)
      end

      # The size in the converted text of the first bytes of a part. Those bytes
      # can end inside a character, so take a few more, up to where converting
      # the part in two gives the same text, or else all of it.
      def converted_size(part, converted, size)
        return 0 if size.zero?

        size.upto([size + MAX_CHARACTER_SIZE, part.bytesize].min) do |split|
          start = convert_part(part.byteslice(0, split))
          rest = convert_part(part.byteslice(split, part.bytesize))
          return start.bytesize if start + rest == converted
        end
        converted.bytesize
      end

      # Text next to a secret that isn't valid in its encoding by itself is
      # UTF-8 with the wrong label, or has lost part of a character to the match.
      def convert_part(part)
        utf8 = part.dup.force_encoding(Encoding::UTF_8)
        Text.transcode(part) || (utf8 if utf8.valid_encoding?) ||
          part.encode(Encoding::UTF_8, invalid: :replace, undef: :replace)
      end

      # A single pattern, longest first, so a secret containing another is
      # matched whole.
      def pattern_for(forms)
        Regexp.union(forms.uniq.sort_by { |s| -s.bytesize })
      end

      # Replace the given spans of a binary string. All of them are found first,
      # so a replacement is never scanned again. Redacting an already redacted
      # value again can only replace more, so it never reveals a secret.
      def filter(bytes, spans)
        position = 0
        result = ''.b
        spans.each do |first, last|
          result << bytes.byteslice(position, first - position) << FILTERED
          position = last
        end
        result << bytes.byteslice(position, bytes.bytesize)
      end

      # Where any of the forms is in a binary string, as the positions of the
      # first byte and of the byte after the last, in order.
      def spans(bytes, forms)
        merge(forms.uniq.flat_map { |form| occurrences(bytes, form) })
      end

      # Every occurrence of a form, with copies that overlap joined. Searching
      # back from the end of a copy finds the last one that overlaps it, so the
      # time taken doesn't depend on how many others there are between them.
      def occurrences(bytes, form)
        found = []
        last = 0
        while (first = bytes.index(form, last))
          copy = first
          while (overlapping = bytes.rindex(form, copy + form.bytesize - 1)) > copy
            copy = overlapping
          end
          last = copy + form.bytesize
          found << [first, last]
        end
        found
      end

      # Join spans that overlap. Ones that only touch stay separate.
      def merge(spans)
        spans.sort_by(&:first).each_with_object([]) do |(first, last), merged|
          if merged.any? && first < merged.last.last
            merged.last[1] = last if last > merged.last.last
          else
            merged << [first, last]
          end
        end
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
      # nothing but U+FFFD would match any other such bytes.
      def text_forms(forms, encoding)
        forms.flat_map do |bytes|
          utf8 = bytes.dup.force_encoding(Encoding::UTF_8)
          converted = Text.transcode(bytes.dup.force_encoding(encoding))
          [(utf8 if utf8.valid_encoding?), (converted unless converted&.delete("\uFFFD")&.empty?)]
        end.compact.map(&:b)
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
