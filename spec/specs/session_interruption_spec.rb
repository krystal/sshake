# frozen_string_literal: true

require 'stringio'
require 'spec_helper'
require 'sshake/session'
require 'support/fake_ssh_connection'

describe SSHake::Session, 'when a command is interrupted' do
  let(:fake) { SSHakeSpecSupport::FakeSSHConnection }
  let(:interrupt) { Class.new(Exception) } # rubocop:disable Lint/InheritException
  let(:klogger) { Klogger.new(:ssh, destination: StringIO.new) }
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

describe SSHake::Session, '#kill!' do
  it 'does nothing when there is no connection' do
    session = described_class.new('host.example.com', 'user')

    expect { session.kill! }.not_to raise_error
    expect(session.connected?).to be false
  end
end
