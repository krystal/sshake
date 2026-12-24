# frozen_string_literal: true

require 'net/ssh'
require 'net/sftp'
require 'timeout'
require 'zlib'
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

    # How many seconds #disconnect waits for the connection to close
    DISCONNECT_TIMEOUT = 5
    private_constant :DISCONNECT_TIMEOUT

    # The errors that closing an already closed or broken connection raises.
    # Net::SSH may close the streams of a compressed connection twice.
    DEAD_CONNECTION_ERRORS = [IOError, SystemCallError, Net::SSH::Exception, Zlib::Error].freeze
    private_constant :DEAD_CONNECTION_ERRORS

    # Interrupts a command that runs past its timeout under a Fiber scheduler,
    # and a #disconnect that takes too long. Timeout.timeout's default there can
    # be Timeout::Error, a StandardError, which code that handles its own errors
    # while a command runs, such as logging or a callback, would take for one of
    # them. #disconnect also has to tell its own limit from a caller's timeout.
    # Each use has a subclass of its own, so that a command run by another
    # command's callback can't take the other's timeout for its own.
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
      # The connections Net::SSH is working on, or that an interruption left
      # without their cleanup finished. A connection isn't in here while one of
      # our callbacks runs on it, as a callback may use the session. Each has the
      # process ID of its ProxyCommand, or true if there is none or it isn't
      # known. An ID is only kept in here, as another process can have the same
      # one after the process has ended.
      @unsettled = {}.compare_by_identity
      # How the last callback ended: nil if it returned, the exception it
      # raised, or :jump if something else ended it, such as a throw
      @callback_exit = nil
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

    # Disconnect the underlying SSH connection. Waits at most 5 seconds for it
    # to close, then shuts it down.
    #
    # @return [void]
    def disconnect
      return false if @session.nil? && @unsettled.empty?

      @unsettled.dup.each_key { |connection| shut_down_and_raise_timeout(connection) }
      close_connection(@session) unless @session.nil?
      true
    end

    # Kill the underlying connection, if there is one
    def kill!
      # The session's own connection may be one of the unsettled ones
      [*@unsettled.keys, @session].compact.uniq.each { |connection| shut_down_and_log(connection) }
      nil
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
      connection = usable_connection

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
          # An error from a callback ends a command with its channel open and
          # its connection kept, and Net::SSH handles any further output, and
          # the server's reply to the exec request if that is still to come,
          # the next time the session is used. All of that is ignored, as a
          # callback's error would then be logged by #disconnect, or raised by
          # another command, whatever this command's redactions and log_output
          # options say. No more input is supplied either, as it could make a
          # command the caller was told had failed do its work, and #end_input
          # has already ended it.
          waiting = true
          # How the wait for the command ended: nil if it returned, :timeout,
          # the exception that ended it, or :jump, as for @callback_exit
          ended = :jump
          @callback_exit = nil
          mark_unsettled(connection)

          Timeout.timeout(options.timeout, (command_timeout if fiber_scheduler?)) do
            channel = connection.open_channel do |ch|
              response.start_time = Time.now

              add_callback(connection, channel, :exec, command_to_execute) do |_, success|
                exec_request = :answered
                unless waiting
                  # The command will never run, so nothing else ends its channel
                  ch.close unless success
                  next
                end
                raise "Command \"#{log_command}\" was unable to execute" unless success

                if options.stdin
                  input_given = true
                  ch.send_data(options.stdin)
                end

                if options.file_to_stream.nil? && options.sudo_password.nil?
                  log :debug, 'Sending EOF to channel'
                  ch.eof!
                end

                add_callback(connection, ch, :on_data) do |_, data|
                  next unless waiting

                  response.stdout += data
                  options.stdout&.call(data)
                  log_output_chunk(:stdout, data, options)
                end

                add_callback(connection, ch, :on_extended_data) do |_, _, data|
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

                add_callback(connection, ch, :on_request, 'exit-status') do |_, data|
                  next unless waiting

                  response.exit_code = data.read_long&.to_i
                  log :info, 'Exited', exit_code: response.exit_code
                end

                add_callback(connection, ch, :on_request, 'exit-signal') do |_, data|
                  handle_exit_signal(response, data, options) if waiting
                end

                if options.file_to_stream
                  add_callback(connection, ch, :on_process) do |_, data|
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
            ended = nil
          end
        rescue command_timeout, Timeout::Error
          ended = :timeout
          log :debug, 'Command timed out'
          response.timeout!
        rescue Exception => e # rubocop:disable Lint/RescueException
          ended = e
          raise
        else
          warn_if_no_exit_status(response)
        ensure
          waiting = false
          if ended == :timeout
            shut_down_and_log(connection)
          elsif sound?(channel, ended)
            end_input(channel)
            shut_down(connection) if unsent?(connection, channel, exec_request, input_given)
          else
            shut_down(connection)
          end
          response.finish_time = Time.now
          # Last, so that an interruption of this cleanup leaves it marked
          @unsettled.delete(connection)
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
      # A copy, and made first so that a bad argument fails before connecting
      data = data.dup.force_encoding('BINARY')

      staging_dir = "/tmp/sshake-tmp-#{SecureRandom.hex(32)}"
      # A random name, so mv into an existing directory never replaces a file
      staged_file = "#{staging_dir}/sshake-tmp-file-#{SecureRandom.hex(32)}"
      created = nil
      moved = false
      begin
        with_sftp do |sftp|
          # The server may create the directory even if the mkdir then fails or
          # is interrupted, and rmdir only removes it while it is empty
          created = :directory
          sftp.mkdir!(staging_dir, permissions: STAGING_DIRECTORY_MODE)
          # The server's umask applies to the mkdir and the open, and can only
          # narrow their modes, so set each one exactly before relying on it
          sftp.setstat!(staging_dir, permissions: STAGING_DIRECTORY_MODE)
          # The server may create the file even if the open then fails or is
          # interrupted, and nothing else can be in the private directory
          created = :file
          upload(sftp, staged_file, data)
          sftp.setstat!(staged_file, permissions: options.file_mode || DEFAULT_FILE_MODE)
        end
        moved = execute("mv #{staged_file} #{path}", options).success?
      ensure
        # Runs for any exception, including Interrupt, so nothing is left in
        # /tmp
        reachable = true
        if created == :file && !moved
          reachable = remove_staged_path(staged_file) { |sftp| sftp.remove!(staged_file) }
        end
        remove_staged_path(staging_dir) { |sftp| sftp.rmdir!(staging_dir) } if created && reachable
      end
    end

    class << self

      def create(*args)
        session = new(*args)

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

    # The connection to use next. Any that an interruption left without their
    # cleanup finished may be broken, or still have a command or its input
    # queued, so they are released first and replaced.
    def usable_connection
      @unsettled.dup.each_key { |connection| release(connection) }
      connect unless connected?
      @session
    end

    # Mark a connection as unsettled. Its ProxyCommand's process ID is noted
    # now, as the pipe no longer tells it once it is closed.
    def mark_unsettled(connection)
      return if @unsettled[connection].is_a?(Integer)

      @unsettled[connection] = proxy_command_pid(connection) || true
    end

    # Register a callback on a channel, or give it to a method that takes one
    def add_callback(connection, channel, method, *args, &block)
      channel.public_send(method, *args) { |*given| run_callback(connection) { block.call(*given) } }
    end

    # Run one of our callbacks, and note how it ends. Net::SSH has finished with
    # the packet by then, so the callback may use the session itself, and the
    # connection is still sound if an error or a throw ends the callback.
    def run_callback(connection)
      # Read first, as an interruption inside Hash#delete would lose the value
      working = @unsettled[connection]
      @unsettled.delete(connection)
      ended = :jump
      result = yield
      ended = nil
      result
    rescue Exception => e # rubocop:disable Lint/RescueException
      ended = e
      raise
    ensure
      # First, and only plain reads and writes, so nothing can interrupt them
      unfinished = @unsettled[connection]
      # Without the process ID, as the callback may have ended the process
      @unsettled[connection] = true if working && !unfinished
      @callback_exit = ended
      if unfinished
        # Left by a use of the session in the callback whose cleanup was skipped
        release(connection)
      elsif working
        mark_unsettled(connection)
      end
    end

    # Whether Net::SSH can go on using the connection after a command. Anything
    # that interrupts Net::SSH itself may stop it halfway through a packet. An
    # error is only known to come from a callback if it is the one that ended
    # the last callback, as Net::SSH may swallow a callback's error and go on.
    # It does so for StopIteration, and the wait then returns early.
    def sound?(channel, ended)
      case ended
      when nil then !channel.active?
      # Raised once Net::SSH has removed the channel the server refused
      when Net::SSH::ChannelOpenFailed then true
      else ended.equal?(@callback_exit)
      end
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
    def unsent?(connection, channel, exec_request, input_given)
      case exec_request
      when :queued then connection.transport.socket.pending_write?
      when :answered then input_given && channel.active? && connection.transport.socket.pending_write?
      else channel.nil? || channel.active?
      end
    end

    # Close a connection cleanly, or shut it down if that fails, takes too long
    # or is interrupted. A caller's own timeout still reaches the caller.
    def close_connection(connection)
      limit = Class.new(CommandTimeout)
      mark_unsettled(connection)
      log :debug, 'Closing connection', id: @id, host: @host
      begin
        Timeout.timeout(DISCONNECT_TIMEOUT, limit) { connection.close }
        let_go_of(connection)
        @unsettled.delete(connection)
        log :debug, 'Connection closed', id: @id, host: @host
      rescue limit
        log :warn, 'Connection not closed in time, shutting it down', id: @id, host: @host
        shut_down_and_raise_timeout(connection)
      rescue Timeout::Error
        raise
      rescue StandardError => e
        log_error(e, 'Connection not closed')
        shut_down_and_raise_timeout(connection)
      end
    ensure
      # Still marked if something interrupted this
      shut_down_and_log(connection) if @unsettled.key?(connection)
    end

    # Shut a connection down and carry on without it. Raises an error that the
    # connection itself didn't cause, such as a caller's timeout, so that the
    # caller doesn't carry on after its deadline.
    def release(connection)
      error = shut_down(connection)
      raise error unless error.nil? || dead_connection_error?(error)
    end

    # Shut a connection down for #disconnect, which only a caller's timeout
    # makes fail
    def shut_down_and_raise_timeout(connection)
      error = shut_down_and_log(connection)
      raise error if error.is_a?(Timeout::Error)
    end

    # Shut a connection down, logging an error and returning it instead of
    # raising it
    def shut_down_and_log(connection)
      log :debug, 'Attemping to shutdown', id: @id, host: @host
      error = shut_down(connection)
      if error
        log_error(error, 'Shutdown failed', id: @id, host: @host)
      else
        log :debug, 'Shutdown success', id: @id, host: @host
      end
      error
    end

    # Close the socket of a connection that can't be closed cleanly, before
    # letting go of it, as nothing can close it after that. Nothing still queued
    # is sent. A StandardError doesn't stop this, and is returned. If this is
    # interrupted, the connection stays marked as unsettled, so that the next
    # use of the session finishes it.
    def shut_down(connection)
      mark_unsettled(connection)
      errors = []
      begin
        errors << error_from { close_socket(connection) { connection.transport.close } }
        errors << error_from { close_socket(connection) { connection.shutdown! } }
      ensure
        reap_proxy_command(connection)
      end
      let_go_of(connection)
      @unsettled.delete(connection)
      errors.compact!
      # The one that matters most to the caller, which is a timeout of its own
      errors.find { |error| error.is_a?(Timeout::Error) } ||
        errors.find { |error| !dead_connection_error?(error) } || errors.first
    end

    # A callback may have replaced the connection with another one by now
    def let_go_of(connection)
      @session = nil if connection.equal?(@session)
    end

    def error_from
      yield
      nil
    rescue StandardError => e
      e
    end

    def dead_connection_error?(error)
      DEAD_CONNECTION_ERRORS.any? { |type| error.is_a?(type) }
    end

    # Closing a ProxyCommand's pipe waits for its process to exit, which it may
    # not do by itself while the server isn't responding, so end it first
    def close_socket(connection)
      pid = proxy_command_pid(connection)
      begin
        Process.kill('TERM', pid) if pid
      rescue SystemCallError
        # The process has already exited
        nil
      end
      yield
    end

    # The process of a ProxyCommand, or nil without one or once its pipe is
    # closed
    def proxy_command_pid(connection)
      socket = connection.transport.socket
      socket.pid if socket.respond_to?(:pid)
    rescue IOError
      nil
    end

    # Don't leave the process of a ProxyCommand behind once its pipe is marked as
    # closed. Ruby marks it before it waits for the process, so an interruption
    # of that wait, in our own close or in one by Net::SSH, leaves it running.
    def reap_proxy_command(connection)
      pid = @unsettled[connection]
      return unless pid.is_a?(Integer) && connection.transport.socket.closed?

      begin
        # Only signal it while it is still our child
        if Process.wait(pid, Process::WNOHANG).nil?
          Process.kill('TERM', pid)
          Process.detach(pid)
        end
      rescue SystemCallError
        # It has already exited, and closing the pipe waited for it
        nil
      end
      @unsettled[connection] = true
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

    # Run SFTP requests, and shut the connection down unless the server answered
    # them all, as Net::SSH may have been interrupted halfway through a packet
    def with_sftp
      connection = usable_connection
      begin
        answered = false
        mark_unsettled(connection)
        result = yield connection.sftp
        answered = true
        result
      rescue Net::SFTP::StatusException, Net::SSH::ChannelOpenFailed
        # Both are the server's answer
        answered = true
        raise
      ensure
        shut_down(connection) unless answered
        @unsettled.delete(connection)
      end
    end

    # Opened without a block, as that would also send a request to close the
    # file after an interruption, when the connection may be broken
    def upload(sftp, path, data)
      file = sftp.file.open(path, TEMPORARY_FILE_FLAGS, DEFAULT_FILE_MODE)
      begin
        file.write(data.slice!(0, 1024)) until data.empty?
      rescue Net::SFTP::StatusException
        file.close
        raise
      end
      file.close
    end

    # Best-effort removal which never raises, so the caller can report the
    # original failure. A timed out command or an interruption closes the
    # connection, so this reconnects first if needed.
    #
    # @return [Boolean] whether there was a connection to use
    def remove_staged_path(path, &block)
      reachable = false
      usable_connection
      reachable = true
      with_sftp(&block)
      true
    rescue StandardError => e
      log_error(e, 'Failed to remove temporary file', id: @id, host: @host, path: path)
      reachable
    end

  end
end
