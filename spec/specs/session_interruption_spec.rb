# frozen_string_literal: true

require 'stringio'
require 'timeout'
require 'spec_helper'
require 'sshake/session'
require 'support/fake_ssh_connection'

describe SSHake::Session, 'when a command is interrupted' do
  let(:fake) { SSHakeSpecSupport::FakeSSHConnection }
  let(:interrupt) { Class.new(Exception) } # rubocop:disable Lint/InheritException
  let(:log) { StringIO.new }
  let(:klogger) { Klogger.new(:ssh, destination: log) }
  let(:session) { described_class.new('host.example.com', 'user', klogger: klogger) }
  let(:connection) { fake.new([fake.exit_status(0)]) }
  let(:reconnection) { fake.new([fake.exit_status(0)]) }

  before { allow(Net::SSH).to receive(:start).and_return(connection, reconnection) }

  # Interrupt the wait for the command once, as soon as the block returns true
  def interrupt_wait
    interrupted = false
    allow(connection).to receive(:loop).and_wrap_original do |original, &block|
      original.call do
        if !interrupted && yield
          interrupted = true
          raise interrupt
        end

        block.call
      end
    end
  end

  def expect_connection_kept
    expect(connection.shut_down?).to be false
    expect(session.session).to be connection
  end

  def sent_eof?
    connection.sent_message_types.any? { |type, _| type == Net::SSH::Connection::Constants::CHANNEL_EOF }
  end

  context 'before the server confirms its channel' do
    before do
      interrupt_wait { true }
      expect { session.execute('first-command') }.to raise_error(interrupt)
    end

    it 'never sends the command when disconnecting' do
      session.disconnect

      expect(connection.sent_commands).to be_empty
      expect(connection.shut_down?).to be true
    end

    it 'only sends the next command, on a new connection' do
      response = session.execute('second-command')

      expect(response.success?).to be true
      expect(connection.sent_commands).to be_empty
      expect(connection.shut_down?).to be true
      expect(reconnection.sent_commands).to eq ['second-command']
    end

    it 'has already shut the connection down when it is killed' do
      expect(connection.shut_down?).to be true
      expect { session.kill! }.not_to raise_error
      expect(connection.sent_commands).to be_empty
    end
  end

  context 'after its exec request is queued but before it is written' do
    it 'shuts the connection down and runs the next command on a new one' do
      connection.transport.socket.pending_write = true
      interrupt_wait { connection.sent_commands.any? }
      expect { session.execute('first-command') }.to raise_error(interrupt)

      expect(connection.shut_down?).to be true
      expect(session.execute('second-command').success?).to be true
      expect(connection.sent_commands).to eq ['first-command']
      expect(reconnection.sent_commands).to eq ['second-command']
    end
  end

  context 'after the server closes its channel but before its exec request is written' do
    it 'shuts the connection down' do
      connection.transport.socket.pending_write = true
      allow(connection).to receive(:loop) do
        channel = connection.channels[0]
        channel.do_open_confirmation(1, 0x200000, 0x8000)
        channel.remote_closed!
        channel.close
        channel.process
        raise interrupt
      end
      expect { session.execute('first-command') }.to raise_error(interrupt)

      expect(connection.sent_commands).to eq ['first-command']
      expect(connection.channels).to be_empty
      expect(connection.shut_down?).to be true
    end
  end

  # Closing a ProxyCommand's pipe waits for its process, which may not exit by
  # itself while the server isn't responding
  context 'on a connection through a ProxyCommand' do
    # Ignores the hangup that only some Net::SSH versions send it
    let(:proxy) { IO.popen(['sh', '-c', 'trap "" HUP; echo ready; exec sleep 60'], 'r+') }

    before do
      expect(proxy.gets).to eq "ready\n"
      proxy.extend(Net::SSH::Transport::PacketStream)
    end

    after { Process.kill('KILL', proxy.pid) unless proxy.closed? }

    it 'closes the connection without waiting for the process to exit' do
      connection.transport = Net::SSH::Transport::Session.allocate
      connection.transport.instance_variable_set(:@socket, proxy)
      interrupt_wait { true }

      Timeout.timeout(5) do
        expect { session.execute('first-command') }.to raise_error(interrupt)
      end
      expect(proxy.closed?).to be true
    end
  end

  context 'while its exec request is being queued' do
    it 'shuts the connection down' do
      allow(connection).to receive(:send_message).and_raise(interrupt)
      expect { session.execute('first-command') }.to raise_error(interrupt)

      expect(connection.shut_down?).to be true
      expect(session.connected?).to be false
    end
  end

  context 'after its exec request is written but before the server answers it' do
    it 'keeps the connection' do
      interrupt_wait { connection.sent_commands.any? }
      expect { session.execute('first-command') }.to raise_error(interrupt)

      expect_connection_kept
    end

    # Without a prompt for the sudo password, such as when sudo doesn't need it
    {
      'stdin' => { stdin: 'script' },
      'a sudo password' => { sudo: { password: 'hunter2' } },
      'a file' => { file_to_stream: StringIO.new('script') }
    }.each do |name, options|
      it "ends its input without sending #{name} the next time the session is used" do
        interrupt_wait { connection.sent_commands.any? }
        expect { session.execute('first-command', options) }.to raise_error(interrupt)
        connection.finish_channels

        expect(connection.sent_input).to eq ''
        expect(sent_eof?).to be true
        expect(options[:file_to_stream]&.pos.to_i).to eq 0
      end
    end

    it 'disconnects cleanly without sending stdin' do
      interrupt_wait { connection.sent_commands.any? }
      expect { session.execute('first-command', stdin: 'script') }.to raise_error(interrupt)
      session.disconnect

      expect(log.string).to include 'Connection closed'
      expect(log.string).not_to include 'Connection not closed'
      expect(connection.sent_input).to eq ''
      expect(sent_eof?).to be true
    end
  end

  context 'by a callback, with only part of its stdin sent' do
    let(:window) { 0x200000 }
    let(:connection) do
      fake.new([-> (ch) { ch.do_data('output') }, -> (ch) { ch.do_window_adjust(window) }, fake.exit_status(0)])
    end

    it 'ends its input without sending the rest' do
      options = { stdin: 'x' * (window + 1), stdout: proc { raise interrupt } }
      expect { session.execute('first-command', options) }.to raise_error(interrupt)
      expect_connection_kept
      connection.finish_channels

      expect(connection.sent_input.bytesize).to eq window
      expect(sent_eof?).to be true
    end
  end

  # Net::SSH would write the input the next time the connection is used
  context 'by a callback, with its input still pending' do
    let(:connection) do
      fake.new([-> (ch) { ch.do_extended_data(1, '[sshake-sudo-password]: ') }, -> (ch) { ch.do_data('output') }])
    end

    {
      'stdin' => { stdin: 'script' },
      'a sudo password' => { sudo: { password: 'hunter2' } },
      'a file' => { file_to_stream: StringIO.new('script') }
    }.each do |name, options|
      it "shuts the connection down when its input is #{name}" do
        connection.transport.socket.pending_write = true
        expect { session.execute('first-command', options.merge(stdout: proc { raise interrupt })) }
          .to raise_error(interrupt)

        expect(connection.sent_input).not_to eq ''
        expect(connection.shut_down?).to be true
        expect(session.connected?).to be false
      end
    end
  end

  context 'by a callback, with writes still pending' do
    let(:connection) { fake.new([-> (ch) { ch.do_data('output') }, fake.exit_status(0)]) }

    it 'keeps the connection' do
      connection.transport.socket.pending_write = true
      expect { session.execute('first-command', stdout: proc { raise interrupt }) }.to raise_error(interrupt)

      expect_connection_kept
    end
  end

  context 'by the server refusing to open its channel' do
    it 'raises the refusal and keeps the connection' do
      allow(connection).to receive(:loop) do
        connection.channels.delete(0).do_open_failed(2, 'connect failed')
      end
      expect { session.execute('first-command') }.to raise_error(Net::SSH::ChannelOpenFailed)

      expect_connection_kept
    end
  end
end

describe SSHake::Session, 'when a command given input completes with writes still pending' do
  it 'keeps the connection' do
    fake = SSHakeSpecSupport::FakeSSHConnection
    connection = fake.new([fake.exit_status(0)])
    connection.transport.socket.pending_write = true
    allow(Net::SSH).to receive(:start).and_return(connection)
    klogger = Klogger.new(:ssh, destination: StringIO.new)
    session = described_class.new('host.example.com', 'user', klogger: klogger)

    expect(session.execute('first-command', stdin: 'script').success?).to be true
    expect(connection.sent_input).to eq 'script'
    expect(connection.shut_down?).to be false
    expect(session.session).to be connection
  end
end

describe SSHake::Session, '#kill!' do
  it 'does nothing when there is no connection' do
    session = described_class.new('host.example.com', 'user')

    expect { session.kill! }.not_to raise_error
    expect(session.connected?).to be false
  end
end
