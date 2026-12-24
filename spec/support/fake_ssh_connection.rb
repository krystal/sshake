# frozen_string_literal: true

require 'net/ssh'

module SSHakeSpecSupport
  # An offline stand-in for Net::SSH::Connection::Session that drives a real
  # Net::SSH::Connection::Channel through a scripted exchange. Each step is a
  # lambda that receives the channel and plays one server-side event. Every
  # channel plays the steps given here, between the server accepting its command
  # and closing it, unless #scripts has all the steps for its number.
  #
  # This avoids requiring net/ssh/test, which permanently patches net-ssh
  # classes and would affect other specs running in the same process.
  class FakeSSHConnection

    Transport = Struct.new(:socket) do
      def close
      end

      def shutdown!
      end
    end
    # Set pending_write for a socket that hasn't written everything sent yet
    Socket = Struct.new(:pending_write) do
      alias_method :pending_write?, :pending_write
    end

    CONFIRM = -> (ch) { ch.do_open_confirmation(1, 0x200000, 0x8000) }
    ACCEPT = lambda(&:do_success)
    REFUSE = lambda(&:do_failure)
    CLOSE = lambda do |ch|
      ch.remote_closed!
      ch.close
      ch.process unless ch.local_closed?
      ch.connection.cleanup_channel(ch)
      ch.do_close
    end

    attr_reader :channels, :options, :logger, :sent, :scripts
    attr_accessor :transport, :sftp

    def initialize(remote_steps)
      @remote_steps = remote_steps
      @scripts = {}
      @steps = []
      @opened = 0
      @channels = {}
      @options = {}
      @logger = nil
      @sent = []
      @transport = Transport.new(Socket.new(false))
      @shut_down = false
    end

    # The steps of a new channel come before those left for the others, so a
    # command run by a callback finishes before the command that called it
    def open_channel(type = 'session', &on_confirm)
      id = @opened
      @opened += 1
      channel = Net::SSH::Connection::Channel.new(self, type, id, &on_confirm)
      steps = @scripts[id] || [CONFIRM, ACCEPT, *@remote_steps, CLOSE]
      @steps.unshift(*steps.map { |step| [channel, step] })
      @channels[id] = channel
    end

    def send_message(message)
      @sent << message
    end

    alias loop_forever loop

    # Like Net::SSH, take StopIteration from a callback as the end of the loop,
    # then handle what else has arrived. Nothing has after any other end.
    def loop
      loop_forever do
        return unless yield

        play_step
      end
      play_step
    end

    def shutdown!
      @shut_down = true
      @transport.shutdown!
    end

    def shut_down?
      @shut_down
    end

    # Like Net::SSH, end the input of any open channel and close it, then
    # handle what the server still sends
    def close
      @channels.each_value do |channel|
        channel.eof!
        channel.close
      end
      finish_channels
      @transport.close
    end

    # Handle what the server still sends on any open channel, as running
    # another command on the same connection does
    def finish_channels
      loop { @channels.any? }
    end

    def cleanup_channel(channel)
      @channels.delete(channel.local_id) if channel.local_closed? && channel.remote_closed?
    end

    def play_step
      raise IOError, 'closed stream' if @shut_down

      channel, step = @steps.shift
      raise 'Scripted SSH exchange exhausted' if step.nil?

      step.call(channel)
      @channels.dup.each_value { |open| open.process unless open.local_closed? }
    end

    # The channel messages sent to the server, as [message type, request type]
    # pairs. The request type is only set for channel requests.
    def sent_message_types
      @sent.map do |message|
        buffer = Net::SSH::Buffer.new(message.to_s)
        type = buffer.read_byte
        buffer.read_long
        request = buffer.read_string if type == Net::SSH::Connection::Constants::CHANNEL_REQUEST
        [type, request]
      end
    end

    # The command strings of the exec requests sent to the server
    def sent_commands
      @sent.zip(sent_message_types).select { |_, (_, request)| request == 'exec' }.map do |message, _|
        buffer = Net::SSH::Buffer.new(message.to_s)
        buffer.read_byte
        buffer.read_long
        buffer.read_string
        buffer.read_bool
        buffer.read_string
      end
    end

    # The input sent to the server for its commands
    def sent_input
      @sent.map do |message|
        buffer = Net::SSH::Buffer.new(message.to_s)
        next unless buffer.read_byte == Net::SSH::Connection::Constants::CHANNEL_DATA

        buffer.read_long
        buffer.read_string
      end.join
    end

    class << self

      def exit_status(code)
        lambda do |ch|
          ch.do_request('exit-status', false, Net::SSH::Buffer.from(:long, code))
        end
      end

      def exit_signal(name, core_dumped: false, error_message: '', language: '')
        payload = Net::SSH::Buffer.from(:string, name, :bool, core_dumped, :string, error_message, :string, language)
        raw_exit_signal(payload)
      end

      def raw_exit_signal(payload)
        lambda do |ch|
          ch.do_request('exit-signal', false, payload)
        end
      end

    end

  end
end
