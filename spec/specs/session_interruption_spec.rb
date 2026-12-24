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

  context 'while its exec request is being queued' do
    it 'shuts the connection down' do
      allow(connection).to receive(:send_message).and_raise(interrupt)
      expect { session.execute('first-command') }.to raise_error(interrupt)

      expect(connection.shut_down?).to be true
      expect(session.connected?).to be false
    end
  end

  context 'after its exec request is written but before the server answers it' do
    {
      'no input' => {},
      'stdin' => { stdin: 'script' },
      'a sudo password' => { sudo: { password: 'hunter2' } },
      'a file' => { file_to_stream: StringIO.new('script') }
    }.each do |name, options|
      it "shuts the connection down without sending any input when given #{name}" do
        interrupt_wait { connection.sent_commands.any? }
        expect { session.execute('first-command', options) }.to raise_error(interrupt)

        expect(connection.shut_down?).to be true
        expect(session.execute('second-command').success?).to be true
        expect(connection.sent_commands.size).to eq 1
        expect(connection.sent_input).to eq ''
        expect(reconnection.sent_commands).to eq ['second-command']
      end
    end
  end

  context 'while Net::SSH handles the close of its channel' do
    it 'shuts the connection down' do
      allow(connection).to receive(:cleanup_channel).and_raise(interrupt)
      expect { session.execute('first-command') }.to raise_error(interrupt)

      expect(connection.shut_down?).to be true
      expect(session.connected?).to be false
    end
  end

  context 'by the end of its thread' do
    it 'shuts the connection down' do
      interrupt_wait { Thread.exit if connection.sent_commands.any? }
      Thread.new { session.execute('first-command') }.join

      expect(connection.shut_down?).to be true
      expect(session.connected?).to be false
    end
  end

  context 'by one of its callbacks' do
    let(:connection) do
      fake.new([-> (ch) { ch.do_data('output') }, -> (ch) { ch.do_extended_data(1, 'error') }, fake.exit_status(0)])
    end

    def expect_connection_reused
      expect_connection_kept
      expect(session.execute('second-command').success?).to be true
      expect(connection.sent_commands).to eq %w[first-command second-command]
    end

    # Runs the block with the command's output, so it can break or return
    def with_output(command, &block)
      session.execute(command, stdout: block)
    end

    def first_output(command)
      with_output(command) { |data| return data }
    end

    [:stdout, :stderr].each do |stream|
      it "keeps the connection when its #{stream} callback raises" do
        expect { session.execute('first-command', stream => proc { raise interrupt }) }.to raise_error(interrupt)

        expect_connection_reused
      end
    end

    it 'keeps the connection when reading its file raises' do
      file = StringIO.new('script')
      allow(file).to receive(:read).and_raise(interrupt)
      expect { session.execute('first-command', file_to_stream: file) }.to raise_error(interrupt)

      expect_connection_reused
    end

    it 'keeps the connection when its callback throws' do
      thrown = catch(:done) { session.execute('first-command', stdout: proc { |data| throw :done, data }) }

      expect(thrown).to eq 'output'
      expect_connection_reused
    end

    it 'keeps the connection when its callback throws while the caller handles an error' do
      begin
        raise 'earlier error'
      rescue RuntimeError
        catch(:done) { session.execute('first-command', stdout: proc { throw :done }) }
      end

      expect_connection_reused
    end

    it 'keeps the connection when its callback breaks' do
      expect(with_output('first-command') { |data| break data }).to eq 'output'
      expect_connection_reused
    end

    it 'keeps the connection when its callback returns from the calling method' do
      expect(first_output('first-command')).to eq 'output'
      expect_connection_reused
    end

    it "keeps the connection when the caller's timeout passes during the callback" do
      expect { Timeout.timeout(0.05) { session.execute('first-command', stdout: proc { sleep }) } }
        .to raise_error(Timeout::Error)

      expect_connection_reused
    end

    # Net::SSH takes StopIteration as the end of its loop
    it 'shuts the connection down when Net::SSH swallows the error and stops waiting' do
      expect(session.execute('first-command', stdout: proc { raise StopIteration }).success?).to be false

      expect(connection.shut_down?).to be true
      expect(session.connected?).to be false
    end

    it 'shuts the connection down when Net::SSH swallows the error and is then interrupted' do
      connection.scripts[0] = [
        fake::CONFIRM, fake::ACCEPT, -> (ch) { ch.do_data('output') }, -> (_) { raise interrupt }
      ]
      expect { session.execute('first-command', stdout: proc { raise StopIteration }) }.to raise_error(interrupt)

      expect(connection.shut_down?).to be true
      expect(session.connected?).to be false
    end

    it 'shuts the connection down when a throw comes out of Net::SSH in the command after one its callback ended' do
      catch(:done) { session.execute('first-command', stdout: proc { throw :done }) }
      expect_connection_kept
      # Before the server's answer, which would run another callback
      connection.scripts[1] = [fake::CONFIRM, -> (_) { throw :done }]
      catch(:done) { session.execute('second-command') }

      expect(connection.shut_down?).to be true
      expect(session.connected?).to be false
    end
  end

  context 'again before its cleanup has finished' do
    let(:connection) { fake.new([-> (ch) { ch.do_data('output') }]) }
    let(:second_interrupt) { Class.new(Exception) } # rubocop:disable Lint/InheritException

    # A callback's error keeps the connection, so only the cleanup of the
    # command's input protects it
    def interrupt_cleanup(skipped)
      connection.transport.socket.pending_write = true
      callback = proc do
        if skipped == :end_input
          allow(connection.channels[0]).to receive(:eof!).and_raise(second_interrupt)
        else
          allow(connection.transport.socket).to receive(:pending_write?).and_raise(second_interrupt)
        end
        raise interrupt
      end
      expect { session.execute('first-command', stdin: 'script', stdout: callback) }.to raise_error(second_interrupt)
      expect(connection.shut_down?).to be false
    end

    [:end_input, :unsent?].each do |skipped|
      context "in #{skipped}" do
        before { interrupt_cleanup(skipped) }

        it 'runs the next command on a new connection' do
          expect(session.execute('second-command').success?).to be true

          expect(connection.shut_down?).to be true
          expect(connection.sent_commands).to eq ['first-command']
          expect(reconnection.sent_commands).to eq ['second-command']
        end

        it 'writes data over a new connection' do
          file = instance_double(Net::SFTP::Operations::File, write: nil, close: nil)
          files = instance_double(Net::SFTP::Operations::FileFactory, open: file)
          sftp = instance_double(Net::SFTP::Session, mkdir!: nil, setstat!: nil, rmdir!: nil, file: files)
          reconnection.define_singleton_method(:sftp) { sftp }

          expect(session.write_data('/etc/example', 'data')).to be true
          expect(connection.shut_down?).to be true
          expect(connection.sent_commands).to eq ['first-command']
        end

        it 'disconnects by shutting the connection down' do
          expect(connection).not_to receive(:close)

          expect(session.disconnect).to be true
          expect(connection.shut_down?).to be true
          expect(session.connected?).to be false
        end
      end
    end

    it "never runs a command after a caller's timeout that arrives while the connection is shut down" do
      interrupt_cleanup(:end_input)
      allow(connection.transport).to receive(:close).and_raise(Timeout::Error)

      expect { session.execute('second-command') }.to raise_error(Timeout::Error)
      expect(connection.shut_down?).to be true
      expect(session.connected?).to be false
      expect(Net::SSH).to have_received(:start).once
      expect(session.execute('third-command').success?).to be true
      expect(reconnection.sent_commands).to eq ['third-command']
    end

    # Zlib::Error is what a compressed connection can raise
    [IOError, Zlib::Error].each do |error|
      it "runs the next command when closing the connection again raises #{error}" do
        interrupt_cleanup(:end_input)
        allow(connection.transport).to receive(:close).and_raise(error)

        expect(session.execute('second-command').success?).to be true
        expect(reconnection.sent_commands).to eq ['second-command']
      end
    end

    it 'disconnects, and logs the error, when shutting the connection down raises' do
      interrupt_cleanup(:end_input)
      allow(connection.transport).to receive(:close).and_raise('shutdown failed')

      expect(session.disconnect).to be true
      expect(session.connected?).to be false
      expect(log.string).to include 'shutdown failed'
    end

    it 'kills the connection as well as one that replaced it' do
      interrupt_cleanup(:end_input)
      session.connect
      session.kill!

      expect(connection.shut_down?).to be true
      expect(reconnection.shut_down?).to be true
      expect(session.connected?).to be false
    end

    it 'keeps a connection that replaced it' do
      interrupt_cleanup(:end_input)
      session.connect

      expect(session.execute('second-command').success?).to be true
      expect(connection.shut_down?).to be true
      expect(session.session).to be reconnection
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

describe SSHake::Session, 'when a callback uses the session' do
  let(:fake) { SSHakeSpecSupport::FakeSSHConnection }
  let(:interrupt) { Class.new(Exception) } # rubocop:disable Lint/InheritException
  let(:klogger) { Klogger.new(:ssh, destination: StringIO.new) }
  let(:session) { described_class.new('host.example.com', 'user', klogger: klogger) }
  let(:connection) { fake.new([-> (ch) { ch.do_data('output') }, fake.exit_status(0)]) }
  let(:reconnection) { fake.new([fake.exit_status(0)]) }

  before { allow(Net::SSH).to receive(:start).and_return(connection, reconnection) }

  it 'runs a nested command on the same connection' do
    nested = nil
    response = session.execute('outer', stdout: proc { nested = session.execute('nested') })

    expect(nested.stdout).to eq 'output'
    expect(response.success?).to be true
    expect(connection.sent_commands).to eq %w[outer nested]
    expect(session.session).to be connection
  end

  it 'fails the outer command when the nested one times out' do
    connection.scripts[1] = [-> (_) { sleep }]
    nested = nil
    expect { session.execute('outer', stdout: proc { nested = session.execute('nested', timeout: 0.05) }) }
      .to raise_error(IOError, 'closed stream')

    expect(nested.timeout?).to be true
    expect(connection.shut_down?).to be true
    expect(session.execute('next').success?).to be true
    expect(reconnection.sent_commands).to eq ['next']
  end

  it 'keeps the connection that the callback replaced its own with' do
    callback = proc do
      session.kill!
      session.execute('nested')
      raise Timeout::Error
    end

    expect(session.execute('outer', stdout: callback).timeout?).to be true
    expect(connection.shut_down?).to be true
    expect(reconnection.shut_down?).to be false
    expect(session.session).to be reconnection
  end

  it 'shuts the connection down when a throw comes out of Net::SSH after the callback caught a nested one' do
    connection.scripts[0] = [fake::CONFIRM, fake::ACCEPT, -> (ch) { ch.do_data('output') }, -> (_) { throw :outer }]
    connection.scripts[1] = [fake::CONFIRM, fake::ACCEPT, -> (ch) { ch.do_data('output') }]
    callback = proc { catch(:nested) { session.execute('nested', stdout: proc { throw :nested }) } }
    catch(:outer) { session.execute('outer', stdout: callback) }

    expect(connection.sent_commands).to eq %w[outer nested]
    expect(connection.shut_down?).to be true
    expect(session.connected?).to be false
  end

  it 'does not keep the connection when writing data in the callback is interrupted' do
    connection.sftp = instance_double(Net::SFTP::Session, rmdir!: nil)
    allow(connection.sftp).to receive(:mkdir!).and_raise(interrupt)
    reconnection.sftp = instance_double(Net::SFTP::Session, rmdir!: nil)

    expect { session.execute('outer', stdout: proc { session.write_data('/etc/example', 'data') }) }
      .to raise_error(interrupt)
    expect(connection.shut_down?).to be true
    expect(session.session).to be reconnection
  end

  # The command queued on it would be sent if it were used again. The outer
  # command's own cleanup differs, depending on what ends that command.
  {
    'the interruption ends the outer command' => false,
    'the outer command then fails on its closed connection' => true
  }.each do |name, rescued|
    it "never uses a connection that replaced its own and was left without its cleanup when #{name}" do
      third_connection = fake.new([fake.exit_status(0)])
      allow(Net::SSH).to receive(:start).and_return(connection, reconnection, third_connection)
      reconnection.scripts[0] = [-> (_) { raise interrupt }, fake::CONFIRM, fake::ACCEPT, fake::CLOSE]
      allow(reconnection.transport).to receive(:close).and_raise(interrupt)
      callback = proc do
        session.kill!
        session.execute('nested')
      rescue interrupt
        raise unless rescued
      end
      expect { session.execute('outer', stdout: callback) }.to raise_error(rescued ? IOError : interrupt)
      expect(reconnection.shut_down?).to be false
      allow(reconnection.transport).to receive(:close)

      expect(session.execute('next').success?).to be true
      expect(reconnection.shut_down?).to be true
      expect(reconnection.sent_commands).to be_empty
      expect(third_connection.sent_commands).to eq ['next']
    end
  end

  context 'and rescues an interruption of the cleanup of a nested command' do
    let(:callback) do
      nested_callback = proc do
        allow(connection.channels[1]).to receive(:eof!).and_raise(interrupt)
        raise 'nested error'
      end
      proc do
        session.execute('nested', stdout: nested_callback)
      rescue interrupt
        nil
      end
    end

    it 'fails the outer command instead of going on with the connection' do
      expect { session.execute('outer', stdout: callback) }.to raise_error(IOError, 'closed stream')

      expect(connection.shut_down?).to be true
      expect(session.connected?).to be false
    end

    it 'raises an error from elsewhere that arrives while the connection is shut down' do
      deadline = Class.new(StandardError)
      allow(connection.transport).to receive(:close).and_raise(deadline)

      expect { session.execute('outer', stdout: callback) }.to raise_error(deadline)
      expect(session.connected?).to be false
    end
  end

  # The nested command's wait also handles what arrives for the outer one
  context 'and the outer command ends the wait of a nested one' do
    def execute_nested(late_steps, options = {})
      outer_output = -> (_) { connection.channels[0].do_data('more') }
      connection.scripts[1] = [fake::CONFIRM, outer_output, *late_steps, fake::CLOSE]
      callback = proc do |data|
        raise 'stop' if data == 'more'

        session.execute('nested', options)
      end
      expect { session.execute('outer', stdout: callback) }.to raise_error('stop')
      expect(connection.sent_commands).to eq %w[outer nested]
      expect(session.session).to be connection
    end

    it 'ignores a late refusal and closes the channel' do
      closing = nil
      execute_nested([fake::REFUSE, -> (ch) { closing = ch.closing? }])

      expect { connection.finish_channels }.not_to raise_error
      expect(closing).to be true
      expect(session.execute('next').success?).to be true
    end

    it 'ends the input of a command that is accepted late without sending it' do
      execute_nested([fake::ACCEPT], stdin: 'script')
      connection.finish_channels

      expect(connection.sent_input).to eq ''
      expect(connection.sent_message_types.count { |type, _| type == Net::SSH::Connection::Constants::CHANNEL_EOF })
        .to eq 2
    end
  end

  it 'raises a refusal while it waits, and keeps the connection' do
    connection.scripts[0] = [fake::CONFIRM, fake::REFUSE, fake::CLOSE]

    expect { session.execute('refused') }.to raise_error('Command "refused" was unable to execute')
    expect(session.session).to be connection
    expect(connection.shut_down?).to be false
    expect(session.execute('next').success?).to be true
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

describe SSHake::Session, 'when shutting the connection down is interrupted' do
  let(:fake) { SSHakeSpecSupport::FakeSSHConnection }
  let(:interrupt) { Class.new(Exception) } # rubocop:disable Lint/InheritException
  let(:klogger) { Klogger.new(:ssh, destination: StringIO.new) }
  let(:session) { described_class.new('host.example.com', 'user', klogger: klogger) }
  let(:connection) { fake.new([fake.exit_status(0)]) }
  let(:reconnection) { fake.new([fake.exit_status(0)]) }

  before { allow(Net::SSH).to receive(:start).and_return(connection, reconnection) }

  # Interrupt the next thing done with the transport, once
  def interrupt_transport
    interrupted = false
    allow(connection).to receive(:transport).and_wrap_original do |original|
      unless interrupted
        interrupted = true
        raise interrupt
      end

      original.call
    end
  end

  it 'finishes it before it removes what an interrupted write staged' do
    connection.sftp = instance_double(Net::SFTP::Session, rmdir!: nil)
    allow(connection.sftp).to receive(:mkdir!) do
      interrupt_transport
      raise 'interrupted'
    end
    reconnection.sftp = instance_double(Net::SFTP::Session, rmdir!: nil)

    expect { session.write_data('/etc/example', 'data') }.to raise_error(interrupt)
    expect(connection.shut_down?).to be true
    expect(reconnection.sftp).to have_received(:rmdir!).once
  end

  it 'runs the next command on a new connection after #kill!' do
    session.connect
    allow(connection.transport).to receive(:close).and_raise(interrupt)
    expect { session.kill! }.to raise_error(interrupt)
    expect(connection.shut_down?).to be false
    allow(connection.transport).to receive(:close)

    expect(session.execute('next').success?).to be true
    expect(connection.shut_down?).to be true
    expect(reconnection.sent_commands).to eq ['next']
  end
end

describe SSHake::Session, 'when a callback is interrupted as it starts' do
  # Ruby can raise an interruption from Hash#delete once the key is gone, which
  # no other method boundary stands in for
  it 'still shuts down the connection that #disconnect was closing' do
    fake = SSHakeSpecSupport::FakeSSHConnection
    interrupt = Class.new(Exception) # rubocop:disable Lint/InheritException
    output = -> (ch) { ch.do_data('output') }
    connection = fake.new([output, output, fake.exit_status(0)])
    allow(Net::SSH).to receive(:start).and_return(connection)
    session = described_class.new('host.example.com', 'user', klogger: Klogger.new(:ssh, destination: StringIO.new))
    expect { session.execute('some-command', stdout: proc { raise 'stop' }) }.to raise_error('stop')

    interrupted = false
    allow(session.instance_variable_get(:@unsettled)).to receive(:delete).and_wrap_original do |original, key|
      original.call(key)
      unless interrupted
        interrupted = true
        raise interrupt
      end
    end

    expect { session.disconnect }.to raise_error(interrupt)
    expect(connection.shut_down?).to be true
    expect(session.connected?).to be false
  end
end

describe SSHake::Session, '#kill!' do
  it 'does nothing when there is no connection' do
    session = described_class.new('host.example.com', 'user')

    expect { session.kill! }.not_to raise_error
    expect(session.connected?).to be false
  end
end

describe SSHake::Session, 'when shutting the connection down raises' do
  let(:fake) { SSHakeSpecSupport::FakeSSHConnection }
  let(:log) { StringIO.new }
  let(:session) { described_class.new('host.example.com', 'user', klogger: Klogger.new(:ssh, destination: log)) }
  let(:connection) { fake.new([-> (_) { sleep }]) }

  before do
    allow(Net::SSH).to receive(:start).and_return(connection)
    allow(connection).to receive(:shutdown!).and_raise(RuntimeError, 'shutdown failed')
  end

  it 'logs the error and lets go of the connection when it is killed' do
    session.connect

    expect { session.kill! }.not_to raise_error
    expect(session.connected?).to be false
    expect(log.string).to include 'shutdown failed'
  end

  it 'still returns the response of a command that timed out' do
    expect(session.execute('some-command', timeout: 0.05).timeout?).to be true
    expect(session.connected?).to be false
    expect(log.string).to include 'shutdown failed'
  end
end

# Closing a ProxyCommand's pipe waits for its process, which may not exit by
# itself while the server isn't responding
describe SSHake::Session, 'on a connection through a ProxyCommand' do
  let(:fake) { SSHakeSpecSupport::FakeSSHConnection }
  let(:interrupt) { Class.new(Exception) } # rubocop:disable Lint/InheritException
  let(:klogger) { Klogger.new(:ssh, destination: StringIO.new) }
  let(:session) { described_class.new('host.example.com', 'user', klogger: klogger) }
  let(:connection) { fake.new([-> (_) { sleep }]) }
  # Only some Net::SSH versions send the process a hangup
  let(:ignored_signals) { 'HUP' }
  let(:proxy) { IO.popen(['sh', '-c', "trap '' #{ignored_signals}; echo ready; exec sleep 60"], 'r+') }

  before do
    @pid = proxy.pid
    expect(proxy.gets).to eq "ready\n"
    proxy.extend(Net::SSH::Transport::PacketStream)
    connection.transport = Net::SSH::Transport::Session.allocate
    connection.transport.instance_variable_set(:@socket, proxy)
    allow(Net::SSH).to receive(:start).and_return(connection)
    session.connect
  end

  after do
    # Only while it is still our child, so its process ID can't have been reused
    if Process.wait(@pid, Process::WNOHANG).nil?
      Process.kill('KILL', @pid)
      Process.wait(@pid)
    end
  rescue Errno::ECHILD
    nil
  end

  # Fails with Timeout::Error if it is still running
  def expect_process_ended
    expect(proxy.closed?).to be true
    Timeout.timeout(5) { Process.wait(@pid) }
  rescue Errno::ECHILD
    nil
  end

  it 'ends the process when a command is interrupted' do
    allow(connection).to receive(:loop).and_raise(interrupt)

    Timeout.timeout(5) { expect { session.execute('some-command') }.to raise_error(interrupt) }
    expect_process_ended
  end

  it 'ends the process when it is killed' do
    Timeout.timeout(5) { session.kill! }

    expect(session.connected?).to be false
    expect_process_ended
  end

  it 'ends the process when a command times out' do
    response = Timeout.timeout(5) { session.execute('some-command', timeout: 0.05) }

    expect(response.timeout?).to be true
    expect(session.connected?).to be false
    expect_process_ended
  end

  # Net::SSH closes the pipe itself once the process has closed its output
  it 'ends the process when a command times out while Net::SSH waits for the process' do
    connection.scripts[0] = [fake::CONFIRM, fake::ACCEPT, -> (ch) { ch.do_data('output') }, -> (_) { proxy.close }]
    output = +''
    response = Timeout.timeout(5) do
      session.execute('some-command', timeout: 0.05, stdout: -> (data) { output << data })
    end

    expect(output).to eq 'output'
    expect(response.timeout?).to be true
    expect(session.connected?).to be false
    expect_process_ended
  end

  # Its process ID may belong to another process once it has been collected
  {
    'killed the connection' => -> { session.kill! },
    'disconnected' => -> { session.disconnect },
    'closed the connection directly' => -> { proxy.close },
    'been interrupted while killing the connection' => lambda do
      # The first step after the process has been collected
      allow(session).to receive(:let_go_of).and_raise(interrupt)
      expect { session.kill! }.to raise_error(interrupt)
      allow(session).to receive(:let_go_of).and_call_original
    end
  }.each do |action, close|
    it "does not look for the process again once a callback has #{action}" do
      connection.scripts[0] = [fake::CONFIRM, fake::ACCEPT, -> (ch) { ch.do_data('output') }]
      allow(connection).to receive(:close) { proxy.close }
      callback = proc do
        Process.kill('TERM', @pid)
        instance_exec(&close)
        expect { Process.wait(@pid) }.to raise_error(Errno::ECHILD)
        allow(Process).to receive(:wait).and_call_original
        raise Timeout::Error
      end

      expect(Timeout.timeout(5) { session.execute('some-command', stdout: callback) }.timeout?).to be true
      expect(Process).not_to have_received(:wait)
      expect(session.connected?).to be false
    end
  end

  it 'does not look for the process again when the end of a callback that disconnected is interrupted' do
    connection.scripts[0] = [fake::CONFIRM, fake::ACCEPT, -> (ch) { ch.do_data('output') }]
    allow(connection).to receive(:close) { proxy.close }
    callback = proc do
      Process.kill('TERM', @pid)
      session.disconnect
      expect { Process.wait(@pid) }.to raise_error(Errno::ECHILD)
      allow(Process).to receive(:wait).and_call_original
      allow(session).to receive(:proxy_command_pid) do
        allow(session).to receive(:proxy_command_pid).and_call_original
        raise interrupt
      end
    end

    expect { session.execute('some-command', stdout: callback) }.to raise_error(interrupt)
    expect(Process).not_to have_received(:wait)
    expect(session.connected?).to be false
  end

  it 'ends the process when the end of a callback and then the wait for the process are interrupted' do
    connection.scripts[0] = [fake::CONFIRM, fake::ACCEPT, -> (ch) { ch.do_data('output') }]
    wait_interrupt = Class.new(interrupt)
    # Ruby marks the pipe as closed before it waits for the process
    allow(connection.transport).to receive(:close) { Timeout.timeout(0.05, wait_interrupt) { proxy.close } }
    # Nothing ends the process before its pipe is closed
    allow(session).to receive(:close_socket).and_yield
    callback = proc do
      allow(session).to receive(:proxy_command_pid) do
        allow(session).to receive(:proxy_command_pid).and_call_original
        raise interrupt
      end
    end

    Timeout.timeout(5) { expect { session.execute('some-command', stdout: callback) }.to raise_error(wait_interrupt) }
    expect_process_ended
  end

  it 'ends the process when a callback rescues interruptions of the whole cleanup of its own use' do
    connection.scripts[0] = [fake::CONFIRM, fake::ACCEPT, -> (ch) { ch.do_data('output') }]
    allow(connection.transport).to receive(:close) { Timeout.timeout(0.05, interrupt) { proxy.close } }
    # Nothing ends the process before its pipe is closed
    allow(session).to receive(:close_socket).and_yield
    callback = proc do
      allow(session).to receive(:reap_proxy_command).and_raise(interrupt)
      expect { session.kill! }.to raise_error(interrupt)
      allow(session).to receive(:reap_proxy_command).and_call_original
    end

    Timeout.timeout(5) { expect { session.execute('some-command', stdout: callback) }.to raise_error(IOError) }
    expect_process_ended
  end

  # As when the server closes the connection right after the command
  it 'does not look for the process again once Net::SSH has closed the connection during a command' do
    close_pipe = lambda do |_|
      Process.kill('TERM', @pid)
      proxy.close
    end
    connection.scripts[0] = [fake::CONFIRM, fake::ACCEPT, fake.exit_status(0), close_pipe, fake::CLOSE]
    expect(Timeout.timeout(5) { session.execute('some-command') }.success?).to be true
    allow(Process).to receive(:wait).and_call_original

    session.kill!
    expect(Process).not_to have_received(:wait)
    expect(session.connected?).to be false
  end

  it 'ends the process when disconnecting takes too long' do
    stub_const('SSHake::Session::DISCONNECT_TIMEOUT', 0.05)

    expect(Timeout.timeout(5) { session.disconnect }).to be true
    expect(session.connected?).to be false
    expect_process_ended
  end

  # With no channels open, only the wait for the process can take this long
  it 'ends the process when disconnecting is interrupted while it waits for the process' do
    expect { Timeout.timeout(0.05) { session.disconnect } }.to raise_error(Timeout::Error)

    expect(session.connected?).to be false
    expect_process_ended
  end

  context 'with a process that takes long to end' do
    let(:ignored_signals) { 'HUP TERM' }

    it 'still collects the process later when killing the connection is interrupted' do
      expect { Timeout.timeout(0.05) { session.kill! } }.to raise_error(Timeout::Error)

      waiter = Thread.list.find { |thread| thread.is_a?(Process::Waiter) && thread.pid == @pid }
      expect(waiter).not_to be_nil
      Process.kill('KILL', @pid)
      expect(waiter.join(5)).to be waiter
      session.kill!
      expect(session.connected?).to be false
    end
  end
end
