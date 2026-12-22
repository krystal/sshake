# frozen_string_literal: true

module SSHake
  # @api private
  module Text

    class << self

      # Return a UTF-8 copy of the value for logs and messages, replacing
      # anything that can't be converted with U+FFFD. The given value is never
      # modified.
      #
      # Channel data arrives as binary, so binary strings, and strings that
      # aren't valid in their own encoding, are read as UTF-8 and scrubbed.
      # Other strings, such as a caller's ISO-8859-1 command, are transcoded.
      #
      # @param [Object, nil] value
      # @return [String, nil]
      def utf8(value)
        return nil if value.nil?

        string = value.to_s
        transcoded = transcode(string)
        return transcoded if transcoded

        string.dup.force_encoding(Encoding::UTF_8).scrub
      end

      # Return a UTF-8 copy of a string that is text in another encoding, or
      # nil if its bytes are read as UTF-8 as they are.
      #
      # @param [String] string
      # @return [String, nil]
      def transcode(string)
        return nil if [Encoding::BINARY, Encoding::UTF_8].include?(string.encoding)
        return nil unless string.valid_encoding?

        string.encode(Encoding::UTF_8, invalid: :replace, undef: :replace)
      rescue EncodingError
        # Encodings with no converter to UTF-8, such as UTF-7
        nil
      end

    end

  end
end
