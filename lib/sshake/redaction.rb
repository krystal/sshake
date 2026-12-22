# frozen_string_literal: true

require 'sshake/text'

module SSHake
  # Replaces secret values in strings that sshake logs, raises or records.
  module Redaction

    FILTERED = '[FILTERED]'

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
      # modified, and a String value always gives a new String. Matching is
      # on bytes, so no value or secret, whatever its encoding or however
      # invalid, can raise.
      #
      # SSHake converts what it logs and raises to UTF-8, which can turn bytes
      # that match no secret into one, such as when a UTF-8 secret is in an
      # ISO-8859-1 command. Text in another encoding is therefore converted
      # first, and always returned as UTF-8.
      #
      # @param [Object] value
      # @param [Array<String>] secrets
      # @return [Object]
      def redact(value, secrets)
        return value unless value.is_a?(String)

        pattern = pattern_for(secrets, value.encoding)
        return value.dup if pattern.nil?

        text = Text.transcode(value) || value
        text.b.gsub(pattern, FILTERED).force_encoding(text.encoding)
      end

      private

      # A single pattern, longest first, so a replacement is never scanned
      # again within one pass and a secret containing another is replaced
      # whole. Redacting an already redacted value again can only replace
      # more, so it never reveals a secret. Each secret's "\r"-stripped form
      # is included as sshake strips "\r" from stderr. Secrets are made binary
      # first so that no String operation depends on their encoding.
      def pattern_for(secrets, encoding)
        secrets = normalize(secrets).flat_map { |s| forms(s, encoding) }
        secrets = (secrets + secrets.map { |s| s.delete("\r") }).reject(&:empty?)
        return nil if secrets.empty?

        Regexp.union(secrets.uniq.sort_by { |s| -s.bytesize })
      end

      # The bytes a secret can have in a value: its own, those of its text in
      # UTF-8, and those its own bytes are converted to if they are in a value
      # with the given encoding.
      def forms(secret, encoding)
        [secret, Text.utf8(secret), Text.utf8(secret.dup.force_encoding(encoding))].map(&:b)
      end

    end

  end
end
