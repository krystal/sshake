# frozen_string_literal: true

require 'sshake/redaction'

module SSHake

  class Error < StandardError
  end

  class ExecutionError < Error

    # @param [SSHake::Response] response
    # @param [Array<String>] redactions values to replace with [FILTERED] in
    #   the message; the response itself is not changed
    def initialize(response, redactions: [])
      @response = response
      @redactions = redactions
    end

    attr_reader :response

    def to_s
      message
    end

    def message
      message = "Failed to execute command: #{text(@response.command)} (stderr: #{text(@response.stderr)})"
      message += " (exit code: #{@response.exit_code})" unless @response.exit_code.nil?
      message += " (exit signal: #{text(@response.exit_signal)})" unless @response.exit_signal.nil?
      message += ' (no exit status)' if @response.exit_code.nil? && @response.exit_signal.nil?
      message
    end

    private

    # Redact the original bytes first so a secret still matches, then convert
    # to UTF-8: channel output arrives as binary strings, so mixing it with
    # UTF-8 text such as the command can raise Encoding::CompatibilityError.
    def text(value)
      Redaction.redact(value.to_s, @redactions).force_encoding(Encoding::UTF_8).scrub
    end

  end

end
