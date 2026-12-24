# frozen_string_literal: true

require 'net/ssh'
require 'net/sftp'
require 'timeout'
require 'sshake/error'
require 'sshake/response'
require 'sshake/base_session'
require 'sshake/text'

module SSHake
  class Session < BaseSession # rubocop:disable Metrics/ClassLength

    # Only create a new file, never write to an existing one
    TEMPORARY_FILE_FLAGS = File::WRONLY | File::CREAT | File::EXCL

    # The mode of the private directory #write_data stages its file in
    STAGING_DIRECTORY_MODE = 0o700

    # Interrupts a command that runs past its timeout under a Fiber scheduler.
    # Timeout.timeout's default there can be Timeout::Error, a StandardError,
    # which code that handles its own errors while a command runs, such as
    # logging or a callback, would take for one of them. Each command uses a
    # subclass of its own, so that a command run by another command's callback
    # can't take the other's timeout for its own.
    class CommandTimeout < Exception # rubocop:disable Lint/InheritException
    end
    private_constant :CommandTimeout

    # The underlying net/ssh session
    #
    # @return [Net::SSH::Session]
    attr_reader :session

    # Return the host to connect to
    #
    # @return [String]
    attr_reader :host

    # Create a new SSH session
    #
    # @return [Sshake::Session]
    def initialize(host, user = nil, **options)
      super
      @host = host
      @user = user
      @session_options = options
      @session_options.delete(:klogger)
    end

    # Return the username for the connection
    #
    # @return [String]
    def user
      @user || ENV.fetch('USER', nil)
    end

    # Return the port that will be connected to
    #
    # @return [Integer]
    def port
      @session_options[:port] || 22
    end

    # Connect to the SSH server
    #
    # @return [void]
    def connect
      log :debug, 'Connecting', id: @id, host: @host, user: @user, port: @session_options[:port] || 22
      @session = Net::SSH.start(@host, user, **@session_options)
      true
    end

    # Is there an established SSH connection
    #
    # @return [Boolean]
    def connected?
      !@session.nil?
    end

    # Disconnect the underlying SSH connection
    #
    # @return [void]
    def disconnect
      return false if @session.nil?

      begin
        log :debug, 'Closing connection', id: @id, host: @host
        @session.close
        log :debug, 'Connection closed', id: @id, host: @host
      rescue StandardError => e
        shutdown_session
        raise if e.is_a?(Timeout::Error)

        log_error(e, 'Connection not closed')
      end
      @session = nil
      true
    end

    # Kill the underlying connection, if there is one
    def kill!
      return if @session.nil?

      log :debug, 'Attemping to shutdown', id: @id, host: @host
      @session.shutdown!
      log :debug, 'Shutdown success', id: @id, host: @host
      @session = nil
    end

    # rubocop:disable Metrics/AbcSize, Metrics/CyclomaticComplexity, Metrics/PerceivedComplexity
    def execute(commands, options = nil, &block)
      options = create_options(options, block)
      command_to_execute = prepare_commands(commands, options)
      # Always a separate object so nothing given to the logger is the
      # command sent to the server.
      log_command = options.redact(command_to_execute)
      
      # Execute the command
      response = Response.new
      response.command = log_command
      connect unless connected?

      with_log_group(id: @id, host: Text.utf8(@host)) do
        log :info, 'Executing command', command: log_command, timeout: options.timeout
        command_timeout = Class.new(CommandTimeout)

        begin
          channel = nil
          # :queued once Net::SSH has the exec request, :answered once the
          # server has replied to it
          exec_request = nil
          # Whether Net::SSH has been given any of the command's input
          input_given = false
          # Interrupting a command after its exec request was sent, such as with
          # an error from a callback, leaves its channel open, and Net::SSH
          # handles the server's reply and any further output the next time the
          # session is used. That output is ignored, as a callback's error would
          # then be logged by #disconnect, or raised by another command, whatever
          # this command's redactions and log_output options say. No more input
          # is supplied either, as it could make a command the caller was told
          # had failed do its work, and #end_input has already ended it.
          waiting = true

          Timeout.timeout(options.timeout, (command_timeout if fiber_scheduler?)) do
            channel = @session.open_channel do |ch|
              response.start_time = Time.now

              channel.exec(command_to_execute) do |_, success|
                exec_request = :answered
                raise "Command \"#{log_command}\" was unable to execute" unless success
                next unless waiting

                if options.stdin
                  input_given = true
                  ch.send_data(options.stdin)
                end

                if options.file_to_stream.nil? && options.sudo_password.nil?
                  log :debug, 'Sending EOF to channel'
                  ch.eof!
                end

                ch.on_data do |_, data|
                  next unless waiting

                  response.stdout += data
                  options.stdout&.call(data)
                  log_output_chunk(:stdout, data, options)
                end

                ch.on_extended_data do |_, _, data|
                  next unless waiting

                  response.stderr += data.delete("\r")
                  options.stderr&.call(data)
                  log_output_chunk(:stderr, data, options)
                  if options.sudo_password && data =~ /^\[sshake-sudo-password\]:\s\z/
                    log :debug, 'Sending sudo password', length: options.sudo_password.length
                    input_given = true
                    ch.send_data "#{options.sudo_password}\n"

                    if options.file_to_stream.nil?
                      log :debug, 'Sending EOF after password'
                      ch.eof!
                    end
                  end
                end

                ch.on_request('exit-status') do |_, data|
                  next unless waiting

                  response.exit_code = data.read_long&.to_i
                  log :info, 'Exited', exit_code: response.exit_code
                end

                ch.on_request('exit-signal') do |_, data|
                  handle_exit_signal(response, data, options) if waiting
                end

                if options.file_to_stream
                  ch.on_process do |_, data|
                    next if ch.eof? || !waiting

                    if ch.output.length < 128 * 1024
                      if data = options.file_to_stream.read(1024 * 1024)
                        input_given = true
                        ch.send_data(data)
                        response.bytes_streamed += data.bytesize
                      else
                        ch.eof!
                      end
                    end
                  end
                end
              end
              exec_request = :queued
            end
            channel.wait
          end
        rescue command_timeout, Timeout::Error
          log :debug, 'Command timed out'
          kill!
          response.timeout!
        else
          warn_if_no_exit_status(response)
        ensure
          waiting = false
          end_input(channel)
          shutdown_session if unsent?(channel, exec_request, input_given)
          response.finish_time = Time.now
        end
      end

      handle_response(response, options)
    end
    # rubocop:enable Metrics/AbcSize, Metrics/CyclomaticComplexity, Metrics/PerceivedComplexity

    # Write data to a file on the remote host. The data is uploaded to an
    # owner-only (0o600) file in a new directory that only the SSH user can
    # enter, then moved into place with the given execution options (for
    # example, with sudo). The file's mode (0o600, or the file_mode option) is
    # set before it is moved, while it is still in that directory, and mv
    # keeps it. The staged file and directory are removed whether or not the
    # write succeeds.
    #
    # @return [Boolean] whether the file was written successfully
    def write_data(path, data, options = nil, &block)
      options = create_options(options, block)
      validate_file_mode(options.file_mode)
      connect unless connected?

      staging_dir = "/tmp/sshake-tmp-#{SecureRandom.hex(32)}"
      # A random name, so mv into an existing directory never replaces a file
      staged_file = "#{staging_dir}/sshake-tmp-file-#{SecureRandom.hex(32)}"
      created = nil
      moved = false
      begin
        # The server may create the directory even if the mkdir then fails or
        # is interrupted, and rmdir only removes it while it is empty
        created = :directory
        @session.sftp.mkdir!(staging_dir, permissions: STAGING_DIRECTORY_MODE)
        # The server's umask applies to the mkdir and the open, and can only
        # narrow their modes, so set each one exactly before relying on it
        @session.sftp.setstat!(staging_dir, permissions: STAGING_DIRECTORY_MODE)
        # The server may create the file even if the open then fails or is
        # interrupted, and nothing else can be in the private directory
        created = :file
        @session.sftp.file.open(staged_file, TEMPORARY_FILE_FLAGS, DEFAULT_FILE_MODE) { |f| upload(f, data) }
        @session.sftp.setstat!(staged_file, permissions: options.file_mode || DEFAULT_FILE_MODE)
        moved = execute("mv #{staged_file} #{path}", options).success?
      ensure
        # Runs for any exception, including Interrupt, so nothing is left in
        # /tmp
        remove_staged_path(staged_file) { |sftp| sftp.remove!(staged_file) } if created == :file && !moved
        remove_staged_path(staging_dir) { |sftp| sftp.rmdir!(staging_dir) } if created
      end
    end

    class << self

      def create(*args, **options)
        session = new(*args, **options)

        if recorder = Thread.current[:sshake_recorder]
          return RecordedSession.new(recorder, session)
        end

        session
      end

    end

    private

    def fiber_scheduler?
      Fiber.respond_to?(:current_scheduler) && !Fiber.current_scheduler.nil?
    end

    # End the input of a command that ended with its channel still open, and
    # discard what Net::SSH hasn't sent of it, which it would otherwise send the
    # next time the session is used. The remote command gets the end of its input
    # then, so it doesn't wait forever for more.
    def end_input(channel)
      return unless channel&.active?

      channel.output.clear!
      channel.eof!
    end

    # Whether a command that has ended may not have had its exec request, or the
    # input it was given, written to the server. Net::SSH would send it the next
    # time the connection is used, even to close it, so the connection has to be
    # shut down instead. A request not queued yet never will be if its channel is
    # no longer active, such as when the server refused to open it. Input can't
    # do anything once the channel is no longer active.
    def unsent?(channel, exec_request, input_given)
      return false if @session.nil?

      case exec_request
      when :queued then @session.transport.socket.pending_write?
      when :answered then input_given && channel.active? && @session.transport.socket.pending_write?
      else channel.nil? || channel.active?
      end
    end

    # Close the socket of a connection that can't be closed cleanly, before
    # letting go of it, as nothing can close it after that. Nothing still queued
    # is sent.
    def shutdown_session
      begin
        terminate_proxy_command(@session.transport.socket)
        @session.transport.close
      ensure
        @session.shutdown!
      end
    rescue StandardError
      # The connection may already be closed or broken
      nil
    ensure
      @session = nil
    end

    # End the process of a ProxyCommand. Closing its pipe waits for it to exit,
    # which it may not do by itself while the server isn't responding.
    def terminate_proxy_command(socket)
      pid = socket.pid if socket.respond_to?(:pid)
      Process.kill('TERM', pid) if pid
    rescue IOError, SystemCallError
      # The pipe is already closed, or the process has already exited
      nil
    end

    # Parse an exit-signal request (RFC 4254 section 6.10): signal name without
    # the "SIG" prefix, core dumped flag, error message and language tag. Short
    # or malformed payloads yield nil fields instead of raising.
    def handle_exit_signal(response, data, options)
      signal = data.read_string
      signal = 'UNKNOWN' if signal.nil? || signal.empty?
      core_dumped = data.read_bool
      # Redact the original bytes before converting to UTF-8, so a secret that
      # is not valid UTF-8 still matches and the log line stays valid UTF-8.
      error_message = Text.utf8(options.redact(data.read_string))

      response.exit_signal = Text.utf8(signal)

      log_tags = { exit_signal: Text.utf8(options.redact(signal)), core_dumped: core_dumped }
      log_tags[:error_message] = error_message unless error_message.nil? || error_message.empty?
      log :info, 'Exited', **log_tags
    end

    # Log an error with the fields Klogger#exception uses. Its message may hold
    # text from the server, such as the reason a server gave for disconnecting.
    # Frames are converted before joining, as joining strings in different
    # encodings can raise. Reading the error's fields is guarded too, so this
    # never raises.
    def log_error(error, message, **tags)
      log :error, message,
          exception: error.class.name,
          exception_message: error.message,
          backtrace: error.backtrace&.first(4)&.map { |frame| Text.utf8(frame) }&.join("\n"),
          **tags
    rescue StandardError => e
      warn_log_failure(e)
    end

    # Log through klogger without letting logging make the caller fail.
    # Channel data is binary and may not be valid UTF-8, which log formatters
    # reject, so the message and String tags are logged as UTF-8 copies.
    # Callers redact first, so redaction sees the original bytes. Any other
    # logger error, such as from a formatter, is reported with Kernel.warn, as
    # Klogger does for its destinations. A command's own timeout is not caught
    # here, but a StandardError from elsewhere that interrupts the logger, such
    # as from Thread#raise, can't be told from a logger error. With no logger,
    # nothing is logged.
    def log(level, message, **tags)
      return if klogger.nil?

      tags = tags.transform_values { |value| value.is_a?(String) ? Text.utf8(value) : value }
      klogger.public_send(level, Text.utf8(message), **tags)
    rescue StandardError => e
      warn_log_failure(e)
    end

    # Run the block once inside a klogger group, so its log lines carry the
    # group's tags. If the logger fails to open the group, the block runs
    # without it. If the logger fails to close the group, the block's work is
    # kept. Errors from the block itself are raised as usual, even when
    # closing the group also fails.
    def with_log_group(**tags)
      return yield if klogger.nil?

      started = false
      block_error = nil
      begin
        klogger.group(**tags) do
          started = true
          begin
            yield
          rescue Exception => e # rubocop:disable Lint/RescueException
            block_error = e
            raise
          end
        end
      rescue StandardError => e
        # Only logger errors are handled here; the block's own error is raised.
        raise if e.equal?(block_error)

        warn_log_failure(e)
        raise block_error if block_error

        yield unless started
      end
    end

    # Best effort: stderr may itself be closed or broken.
    def warn_log_failure(error)
      Kernel.warn "SSHake could not log (#{error.class}): #{Text.utf8(error.message)}"
      nil
    rescue StandardError
      nil
    end

    def warn_if_no_exit_status(response)
      return unless response.exit_code.nil? && response.exit_signal.nil?

      log :warn, 'Channel closed without an exit status or signal'
    end

    # Output is never logged for a command with redactions, as a secret may be
    # split across chunks. The data is converted before the "\r" is removed,
    # as String#delete raises on invalid UTF-8. Only the logged copy is
    # converted.
    def log_output_chunk(stream, data, options)
      return unless options.log_output? && options.redactions.empty?

      log :debug, "[#{stream}] #{Text.utf8(data).delete("\r").strip}"
    end

    def upload(file, data)
      d = data.dup.force_encoding('BINARY')
      file.write(d.slice!(0, 1024)) until d.empty?
    end

    # Best-effort removal which never raises, so the caller can report the
    # original failure. A timed out command kills the connection, so reconnect
    # first if needed.
    def remove_staged_path(path)
      connect unless connected?
      yield @session.sftp
    rescue StandardError => e
      log_error(e, 'Failed to remove temporary file', id: @id, host: @host, path: path)
    end

  end
end
