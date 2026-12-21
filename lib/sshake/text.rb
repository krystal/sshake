# frozen_string_literal: true

module SSHake
  # @api private
  module Text

    class << self

      # Return a UTF-8 copy of the value for logs and messages. Channel data
      # arrives as binary, and bytes that aren't valid UTF-8 break log
      # formatters and string concatenation, so each invalid byte sequence
      # becomes U+FFFD. The given value is never modified.
      #
      # @param [Object, nil] value
      # @return [String, nil]
      def utf8(value)
        return nil if value.nil?

        value.to_s.dup.force_encoding(Encoding::UTF_8).scrub
      end

    end

  end
end
