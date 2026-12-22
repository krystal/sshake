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

    # More bytes than are converted to one character in any encoding. The most
    # is nine, for a Korean syllable that UTF8-MAC splits into its letters.
    MAX_CHARACTER_SIZE = 16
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
      # A match can also cut a character of another secret, which is then only
      # in the value converted whole. Such a secret, and one that overlaps a
      # match, is hidden by finding where its bytes are in the converted parts.
      # Splitting the value there instead could cut yet another character.
      def redact_text(value, secrets)
        bytes = value.b
        pattern = pattern_for(secrets)
        between = bytes.split(pattern, -1).each { |part| part.force_encoding(value.encoding) }
        matches = bytes.scan(pattern).each { |match| match.force_encoding(value.encoding) }
        whole = Text.transcode(value)
        return nil unless whole || between.all? { |part| Text.transcode(part) }

        parts = between.zip(matches).flatten.compact.map { |part| read_part(part) }
        text = parts.map(&:last).join
        forms = text_forms(secrets, value.encoding)
        hidden = spans(bytes, secrets)
        if whole && whole != text
          hidden = merge(hidden + map_spans(spans(whole.b, forms), [[value, whole]], to_source: true))
        end

        text = text.b
        filter(text, merge(map_spans(hidden, parts) + spans(text, forms))).force_encoding(Encoding::UTF_8)
      end

      # A part of a value, labelled with the encoding it is read in, and its
      # text in UTF-8. A part that isn't valid in its encoding by itself is
      # UTF-8 with the wrong label, or has lost part of a character to a match.
      def read_part(part)
        text = Text.transcode(part)
        return [part, text] if text

        utf8 = part.dup.force_encoding(Encoding::UTF_8)
        return [utf8, utf8] if utf8.valid_encoding?

        [part, convert(part)]
      rescue EncodingError
        # The encoding has no converter
        [utf8, utf8.scrub]
      end

      def convert(string)
        string.encode(Encoding::UTF_8, invalid: :replace, undef: :replace)
      end

      # Where spans of the source of some parts are in their text, or the reverse
      # with to_source. The parts are pairs as read_part gives them, and count as
      # joined, so a span can cover several. Spans are in order, don't overlap,
      # and are widened to whole characters.
      def map_spans(spans, parts, to_source: false)
        from, to = to_source ? [1, 0] : [0, 1]
        edges = spans.flatten
        mapped = []
        offsets = [0, 0]
        parts.each do |part|
          sizes = part.map(&:bytesize)
          first = last = [0, 0]
          while (edge = edges[mapped.size]) && edge < offsets[from] + sizes[from]
            position = edge - offsets[from]
            while last[from] < position
              first = last
              last = character_end(*part, *last)
            end
            # Every other edge is the start of a span
            start_inside = mapped.size.even? && position < last[from]
            mapped << (offsets[to] + (start_inside ? first : last)[to])
          end
          offsets = [offsets[0] + sizes[0], offsets[1] + sizes[1]]
        end
        mapped << offsets[to] while mapped.size < edges.size
        mapped.each_slice(2).to_a
      end

      # Where the character at the given positions of a part's source and text
      # ends in each. Characters that are only converted together, such as a
      # letter and its accent, count as one, and so does the rest of the part if
      # no few bytes of the source give the text there.
      def character_end(source, text, source_position, text_position)
        following = source.byteslice(source_position, MAX_CHARACTER_SIZE)
        size = 0
        following.each_char do |char|
          size += char.bytesize
          converted = convert(following.byteslice(0, size))
          next if converted.empty? || text.byteslice(text_position, converted.bytesize) != converted
          # Bytes that aren't valid can be replaced together with those after them
          next unless char.valid_encoding? ||
                      converted + convert(following.byteslice(size, MAX_CHARACTER_SIZE)) == convert(following)

          return [source_position + size, text_position + converted.bytesize]
        end
        [source.bytesize, text.bytesize]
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
