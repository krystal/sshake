# frozen_string_literal: true

require 'json'
require 'stringio'
require 'timeout'
require 'spec_helper'
require 'sshake/session'
require 'support/fake_ssh_connection'

# Net::SSH delivers channel data as binary (ASCII-8BIT) strings. Logging those
# bytes as they are breaks Klogger's formatters: the JSON formatter raises
# JSON::GeneratorError for bytes that aren't valid UTF-8 (and, with json 3, for
# any non-ASCII binary string), and the go formatter raises
# Encoding::CompatibilityError when a line also holds non-ASCII UTF-8 text.
describe SSHake::Session, '#execute logging of bytes that are not UTF-8' do
  let(:log) { StringIO.new }
  let(:formatter) { :json }
  let(:host) { 'host.example.com' }
  let(:klogger) { Klogger.new(:ssh, destination: log, formatter: formatter) }
  let(:session) { described_class.new(host, 'user', klogger: klogger) }
  let(:fake) { SSHakeSpecSupport::FakeSSHConnection }

  # "café" in Latin-1, which is not valid UTF-8
  let(:latin1) { "caf\xE9".b }
  # "café" in UTF-8, as Net::SSH delivers it
  let(:utf8_as_binary) { "caf\xC3\xA9".b }

  def execute_with(steps, options = nil, command = 'some-command')
    @connection = fake.new(steps)
    allow(Net::SSH).to receive(:start).and_return(@connection)
    session.execute(command, options)
  end

  def stdout_step(data)
    -> (ch) { ch.do_data(data) }
  end

  def stderr_step(data)
    -> (ch) { ch.do_extended_data(1, data) }
  end

  # A Fiber scheduler raises the error Timeout.timeout gives it in the waiting
  # code. This keeps the first one, that of the outermost command, so an
  # example can raise it at a chosen point.
  # Net::SSH is stubbed, so nothing else uses the scheduler.
  def stub_fiber_scheduler
    scheduler = double('Fiber scheduler')
    allow(scheduler).to receive(:timeout_after) do |sec, error, _message, &block|
      @timeout_error ||= error
      block.call(sec)
    end
    allow(Fiber).to receive(:current_scheduler).and_return(scheduler)
  end

  def log_lines
    log.string.each_line.map { |line| JSON.parse(line) }
  end

  def log_messages
    log_lines.map { |line| line['message'] }
  end

  def exec_request_count
    @connection.sent_message_types.count { |_, request| request == 'exec' }
  end

  def sent_eof?
    @connection.sent_message_types.any? { |type, _| type == Net::SSH::Connection::Constants::CHANNEL_EOF }
  end

  # The command string of the exec request sent to the server
  def sent_command
    message = @connection.sent.first
    buffer = Net::SSH::Buffer.new(message.to_s)
    buffer.read_byte
    buffer.read_long
    expect(buffer.read_string).to eq 'exec'
    buffer.read_bool
    buffer.read_string
  end

  context 'when stdout is not valid UTF-8' do
    it 'returns the original bytes and logs a scrubbed copy' do
      chunks = []
      response = execute_with([stdout_step(latin1), fake.exit_status(0)], stdout: proc { |data| chunks << data })

      expect(response.success?).to be true
      expect(response.stdout.encoding).to eq Encoding::BINARY
      expect(response.stdout.bytes).to eq latin1.bytes
      expect(chunks.map(&:bytes)).to eq [latin1.bytes]
      expect(log_messages).to include "[stdout] caf\uFFFD"
    end
  end

  context 'when stdout is UTF-8 delivered as binary' do
    it 'logs the text' do
      response = execute_with([stdout_step("#{utf8_as_binary}\r\n"), fake.exit_status(0)])

      expect(response.stdout.bytes).to eq "#{utf8_as_binary}\r\n".bytes
      expect(log_messages).to include "[stdout] caf\u00e9"
    end
  end

  context 'when a UTF-8 character is split across two chunks' do
    it 'returns the whole character and logs each chunk scrubbed' do
      response = execute_with([stdout_step("caf\xC3".b), stdout_step("\xA9!".b), fake.exit_status(0)])

      expect(response.stdout.bytes).to eq utf8_as_binary.bytes + [33]
      expect(log_messages).to include "[stdout] caf\uFFFD", "[stdout] \uFFFD!"
    end
  end

  context 'when stderr is not valid UTF-8' do
    it 'returns the original bytes and logs a scrubbed copy' do
      chunks = []
      steps = [stderr_step("#{latin1}\r\n"), fake.exit_status(1)]
      response = execute_with(steps, stderr: proc { |data| chunks << data })

      expect(response.success?).to be false
      expect(response.stderr.bytes).to eq "#{latin1}\n".bytes
      expect(chunks.map(&:bytes)).to eq ["#{latin1}\r\n".bytes]
      expect(log_messages).to include "[stderr] caf\uFFFD"
    end
  end

  context 'when the command is not valid UTF-8' do
    it 'sends the original bytes and logs a scrubbed copy' do
      command = "echo #{latin1}"
      response = execute_with([fake.exit_status(0)], nil, command)

      expect(sent_command.bytes).to eq command.bytes
      expect(response.command.bytes).to eq command.bytes
      executing = log_lines.find { |line| line['message'] == 'Executing command' }
      expect(executing['command']).to eq "echo caf\uFFFD"
    end
  end

  context 'when the command is in another encoding' do
    it 'sends the original bytes and logs the command converted to UTF-8' do
      command = "echo caf\u00e9".encode(Encoding::ISO_8859_1)
      execute_with([fake.exit_status(0)], nil, command)

      expect(sent_command.bytes).to eq command.bytes
      executing = log_lines.find { |line| line['message'] == 'Executing command' }
      expect(executing['command']).to eq "echo caf\u00e9"
    end
  end

  context 'when the command has a secret and bytes that are not valid UTF-8' do
    it 'logs the redacted command as UTF-8' do
      command = "deploy #{latin1} s3cr3t-token"
      execute_with([fake.exit_status(0)], { redact: 's3cr3t-token' }, command)

      expect(sent_command.bytes).to eq command.bytes
      executing = log_lines.find { |line| line['message'] == 'Executing command' }
      expect(executing['command']).to eq "deploy caf\uFFFD [FILTERED]"
    end
  end

  context 'when the exit signal error message is not valid UTF-8' do
    it 'logs a scrubbed copy' do
      execute_with([fake.exit_signal('TERM', error_message: "stopped: #{latin1}")])

      exited = log_lines.find { |line| line['message'] == 'Exited' }
      expect(exited['error_message']).to eq "stopped: caf\uFFFD"
    end
  end

  context 'with the go formatter and a non-ASCII host' do
    let(:formatter) { :go }
    let(:host) { "h\u00f4te.example.com" }

    it 'logs output that is not valid UTF-8' do
      response = execute_with([stdout_step(latin1), stderr_step(utf8_as_binary), fake.exit_status(0)])

      expect(response.success?).to be true
      expect(log.string).to include "[stdout] caf\uFFFD"
      expect(log.string).to include "[stderr] caf\u00e9"
    end
  end

  context 'with the go formatter and a host given as binary' do
    let(:formatter) { :go }
    let(:host) { "h\xC3\xB4te.example.com".b }

    it 'logs output that is not ASCII' do
      response = execute_with([stdout_step(utf8_as_binary), fake.exit_status(0)])

      expect(response.success?).to be true
      expect(log.string).to include "[stdout] caf\u00e9"
      expect(log.string).to include "host=h\u00f4te.example.com"
    end
  end

  context 'when the logger raises' do
    # A logger tag that SSHake doesn't control, which the JSON formatter
    # rejects on every line
    let(:klogger) { Klogger.new(:ssh, destination: log, formatter: :json, tags: { app: latin1 }) }

    it 'warns and still runs the command' do
      response = nil
      expect { response = execute_with([stdout_step('ok'), fake.exit_status(0)]) }
        .to output(/SSHake could not log \(JSON::GeneratorError\)/).to_stderr

      expect(response.success?).to be true
      expect(response.stdout).to eq 'ok'
      expect(log.string).to be_empty
    end

    it 'still runs the command when the warning cannot be written' do
      allow(Kernel).to receive(:warn).and_raise(Errno::EPIPE)

      response = execute_with([stdout_step('ok'), fake.exit_status(0)])

      expect(response.success?).to be true
      expect(Kernel).to have_received(:warn).at_least(:once)
    end
  end

  context 'when the logger raises an exception that is not a StandardError' do
    let(:interrupt) { Class.new(Exception) } # rubocop:disable Lint/InheritException

    it 'does not rescue it' do
      allow(klogger).to receive(:debug).and_call_original
      allow(klogger).to receive(:debug).with(start_with('[stdout]')).and_raise(interrupt)

      expect { execute_with([stdout_step('ok'), fake.exit_status(0)]) }.to raise_error(interrupt)
    end
  end

  context 'when the command times out while logging' do
    before { stub_fiber_scheduler }

    it 'reports the command as timed out' do
      allow(klogger).to receive(:debug).and_call_original
      allow(klogger).to receive(:debug).with(start_with('[stdout]')) { raise @timeout_error }

      response = nil
      expect { response = execute_with([stdout_step('ok'), fake.exit_status(0)]) }.not_to output.to_stderr

      expect(response.timeout?).to be true
      expect(log_messages).to include 'Command timed out'
    end

    it 'reports the command as timed out without a Fiber scheduler' do
      allow(Fiber).to receive(:current_scheduler).and_return(nil)
      allow(klogger).to receive(:debug).and_call_original
      # Blocks until Timeout's own thread interrupts it, which only time does
      allow(klogger).to receive(:debug).with(start_with('[stdout]')) { sleep }

      response = nil
      expect { response = execute_with([stdout_step('ok'), fake.exit_status(0)], timeout: 0.05) }
        .not_to output.to_stderr
      expect(response.timeout?).to be true
    end

    # Timeout's own exception gets past a logger that rescues Exception
    it 'leaves the exception class to Timeout without a Fiber scheduler' do
      allow(Fiber).to receive(:current_scheduler).and_return(nil)
      allow(Timeout).to receive(:timeout).and_call_original
      execute_with([fake.exit_status(0)], timeout: 5)
      expect(Timeout).to have_received(:timeout).with(5, nil)
    end

    it 'reports the command as timed out when it happens while warning' do
      allow(klogger).to receive(:debug).and_call_original
      allow(klogger).to receive(:debug).with(start_with('[stdout]')).and_raise(IOError, 'log closed')
      allow(Kernel).to receive(:warn) { raise @timeout_error }

      expect(execute_with([stdout_step('ok'), fake.exit_status(0)]).timeout?).to be true
    end
  end

  context 'when the command times out while a callback runs another command' do
    it 'reports the outer command as timed out, not the inner one' do
      stub_fiber_scheduler
      inner_connection = fake.new([-> (_ch) { raise @timeout_error }])
      inner_session = described_class.new('inner.example.com', 'user', klogger: klogger)
      inner_response = nil
      callback = proc do
        allow(Net::SSH).to receive(:start).and_return(inner_connection)
        inner_response = inner_session.execute('inner-command')
      end

      response = execute_with([stdout_step('ok'), fake.exit_status(0)], stdout: callback)

      expect(response.timeout?).to be true
      expect(session.connected?).to be false
      expect(inner_response).to be_nil
      # The timeout interrupted the inner command's wait
      expect(inner_session.connected?).to be false
    end
  end

  # Such as a logger that sends its lines over HTTP
  context 'when the logger raises a timeout of its own' do
    it 'warns and still runs the command' do
      stub_fiber_scheduler
      allow(klogger).to receive(:debug).and_call_original
      allow(klogger).to receive(:debug).with(start_with('[stdout]')).and_raise(Timeout::Error)

      response = nil
      expect { response = execute_with([stdout_step('ok'), fake.exit_status(0)]) }
        .to output(/SSHake could not log \(Timeout::Error\)/).to_stderr
      expect(response.success?).to be true
    end
  end

  # A command ended by its callback leaves its channel open, and Net::SSH handles
  # the output still arriving on it the next time the session is used.
  context 'when a command is interrupted before its output has all arrived' do
    let(:late_steps) { [stdout_step('late s3cr3t'), stderr_step('late s3cr3t'), fake.exit_status(0)] }

    [{ redact: 's3cr3t' }, { log_output: false }].each do |options|
      it "ignores the late output, so a callback's error is not logged with it, given #{options.keys.first}" do
        chunks = []
        callback = proc do |data|
          chunks << data
          raise "unexpected output: #{data}"
        end
        expect { execute_with([stdout_step('first'), *late_steps], options.merge(stdout: callback, stderr: callback)) }
          .to raise_error('unexpected output: first')

        expect(session.disconnect).to be true
        expect(log.string).not_to include('s3cr3t')
        expect(log_messages).to include 'Connection closed'
        expect(chunks).to eq ['first']
        expect(@connection.channels).to be_empty
      end
    end

    # sudo has not started its command yet, and the caller was told it failed
    it 'ends the input at a sudo password prompt instead of sending the password' do
      steps = [stdout_step('first'), stderr_step('[sshake-sudo-password]: '), fake.exit_status(1)]
      options = { sudo: { user: 'root', password: 'hunter2' }, stdout: proc { raise 'stop' } }
      expect { execute_with(steps, options) }.to raise_error('stop')

      expect(sent_eof?).to be false
      @connection.finish_channels
      expect(sent_eof?).to be true
      expect(@connection.sent.join).not_to include('hunter2')
    end

    it 'disconnects without an error when a sudo password prompt is outstanding' do
      steps = [stdout_step('first'), stderr_step('[sshake-sudo-password]: '), fake.exit_status(1)]
      options = { sudo: { user: 'root', password: 'hunter2' }, stdout: proc { raise 'stop' } }
      expect { execute_with(steps, options) }.to raise_error('stop')

      session.disconnect
      expect(log_messages).to include 'Connection closed'
    end

    # The caller may have closed the file, or be sending it again
    it 'ends the input of a file being streamed without reading more of it' do
      # More than the 1 MB sent before the output that interrupts the command
      file = StringIO.new('x' * ((1024 * 1024) + 1))
      expect { execute_with([stdout_step('first'), *late_steps], file_to_stream: file, stdout: proc { raise 'stop' }) }
        .to raise_error('stop')
      file.close

      expect(sent_eof?).to be false
      @connection.finish_channels
      expect(sent_eof?).to be true
    end

    it 'does not log its exit, as the options may have changed since' do
      options = SSHake::ExecutionOptions.from_hash(redact: 's3cr3t', stdout: proc { raise 'stop' })
      steps = [stdout_step('first'), fake.exit_signal('TERM', error_message: 'late s3cr3t'), fake.exit_status(0)]
      expect { execute_with(steps, options) }.to raise_error('stop')
      options.redactions = 'other'

      @connection.finish_channels
      expect(log.string).not_to include('late')
      expect(log_messages).not_to include 'Exited'
    end
  end

  context 'when there is no logger' do
    it 'runs the command once without logging or warning' do
      session.klogger = nil
      response = nil

      expect { response = execute_with([stdout_step('ok'), fake.exit_status(0)]) }.not_to output.to_stderr
      expect(response.success?).to be true
      expect(response.stdout).to eq 'ok'
      expect(exec_request_count).to eq 1
    end

    it 'raises an error from the command without warning or running it again' do
      session.klogger = nil
      error = IOError.new('connection lost')

      expect do
        expect { execute_with([-> (_ch) { raise error }]) }.to raise_error(be(error))
      end.not_to output.to_stderr
      expect(exec_request_count).to eq 1
    end
  end

  context 'when the logger fails to open its group' do
    it 'runs the command once and logs without the group' do
      allow(klogger).to receive(:group).and_raise(IOError, 'group failed')
      response = nil

      expect { response = execute_with([fake.exit_status(0)]) }
        .to output(/SSHake could not log \(IOError\): group failed/).to_stderr
      expect(response.success?).to be true
      expect(exec_request_count).to eq 1
      expect(log_messages).to include 'Executing command', 'Exited'
    end
  end

  context 'when the logger fails to close its group' do
    it 'runs the command once and returns its response' do
      allow(klogger).to receive(:group) do |&block|
        block.call
        raise IOError, 'group failed'
      end
      response = nil

      expect { response = execute_with([fake.exit_status(0)]) }
        .to output(/SSHake could not log \(IOError\): group failed/).to_stderr
      expect(response.success?).to be true
      expect(exec_request_count).to eq 1
    end
  end

  context 'when the command fails inside the logger group' do
    let(:error) { IOError.new('connection lost') }
    let(:failing_step) { -> (_ch) { raise error } }

    it 'raises the error without a warning or running the command again' do
      expect do
        expect { execute_with([failing_step]) }.to raise_error(be(error))
      end.not_to output.to_stderr
      expect(exec_request_count).to eq 1
    end

    it 'raises the error when the logger also fails to close its group' do
      allow(klogger).to receive(:group) do |&block|
        block.call
      ensure
        raise IOError, 'group failed'
      end

      expect { execute_with([failing_step]) }
        .to raise_error(be(error))
        .and output(/SSHake could not log \(IOError\): group failed/).to_stderr
      expect(exec_request_count).to eq 1
    end
  end
end

describe SSHake::Session, '#disconnect' do
  let(:log) { StringIO.new }
  let(:session) do
    described_class.new('host.example.com', 'user', klogger: Klogger.new(:ssh, destination: log, formatter: :json))
  end

  def connect_with_close_error(error)
    @connection = double('Net::SSH session', shutdown!: nil, transport: double('transport', socket: nil, close: nil))
    allow(@connection).to receive(:close).and_raise(error) if error
    allow(Net::SSH).to receive(:start).and_return(@connection)
    session.connect
  end

  it 'logs an error that closing the connection raises, with a scrubbed message' do
    error = Net::SSH::Disconnect.new("disconnected: caf\xE9".b)
    # Frames in different encodings, which can't be joined as they are
    error.set_backtrace(["caf\xE9.rb:1".b, "h\u00f4te.rb:2"])
    connect_with_close_error(error)

    expect(session.disconnect).to be true
    expect(session.connected?).to be false
    expect(@connection).to have_received(:shutdown!)
    error = log.string.each_line.map { |line| JSON.parse(line) }.find { |line| line['severity'] == 'error' }
    expect(error).to include(
      'message' => 'Connection not closed',
      'exception' => 'Net::SSH::Disconnect',
      'exception_message' => "disconnected: caf\uFFFD",
      'backtrace' => "caf\uFFFD.rb:1\nh\u00f4te.rb:2"
    )
  end

  it 'does not shut down a connection that closes' do
    connect_with_close_error(nil)
    allow(@connection).to receive(:close)

    expect(session.disconnect).to be true
    expect(session.connected?).to be false
    expect(@connection).not_to have_received(:shutdown!)
  end

  it "raises a caller's timeout that arrives while closing, after shutting the connection down" do
    connect_with_close_error(Timeout::Error)

    expect { session.disconnect }.to raise_error(Timeout::Error)
    expect(session.connected?).to be false
    expect(@connection).to have_received(:shutdown!)
  end

  it 'shuts the connection down when closing is interrupted' do
    interrupt = Class.new(Exception) # rubocop:disable Lint/InheritException
    connect_with_close_error(interrupt)

    expect { session.disconnect }.to raise_error(interrupt)
    expect(session.connected?).to be false
    expect(@connection).to have_received(:shutdown!)
  end

  it 'shuts the connection down when a throw ends the closing' do
    connect_with_close_error(nil)
    allow(@connection).to receive(:close) { throw :done, 'thrown' }

    expect(catch(:done) { session.disconnect }).to eq 'thrown'
    expect(session.connected?).to be false
    expect(@connection).to have_received(:shutdown!)
  end

  it 'shuts the connection down when it takes too long to close' do
    stub_const('SSHake::Session::DISCONNECT_TIMEOUT', 0.05)
    connect_with_close_error(nil)
    allow(@connection).to receive(:close) { sleep }

    expect(Timeout.timeout(5) { session.disconnect }).to be true
    expect(session.connected?).to be false
    expect(@connection).to have_received(:shutdown!)
    expect(log.string).to include 'Connection not closed in time'
  end

  it "raises a caller's timeout that is shorter than its own, after shutting the connection down" do
    connect_with_close_error(nil)
    allow(@connection).to receive(:close) { sleep }

    expect { Timeout.timeout(0.05) { session.disconnect } }.to raise_error(Timeout::Error)
    expect(session.connected?).to be false
    expect(@connection).to have_received(:shutdown!)
  end

  it "raises a caller's timeout that arrives while shutting the connection down" do
    connect_with_close_error(Net::SSH::Disconnect)
    allow(@connection.transport).to receive(:close).and_raise(Timeout::Error)
    allow(@connection).to receive(:shutdown!).and_raise(IOError, 'closed stream')

    expect { session.disconnect }.to raise_error(Timeout::Error)
    expect(session.connected?).to be false
    expect(@connection).to have_received(:shutdown!)
  end

  it 'still disconnects when the connection cannot be shut down either' do
    connect_with_close_error(Net::SSH::Disconnect)
    allow(@connection).to receive(:shutdown!).and_raise(IOError, 'closed stream')

    expect(session.disconnect).to be true
    expect(session.connected?).to be false
  end

  it "raises a caller's timeout that ended the closing even when the shutdown raises another error" do
    connect_with_close_error(Timeout::Error)
    allow(@connection).to receive(:shutdown!).and_raise('shutdown failed')

    expect { session.disconnect }.to raise_error(Timeout::Error)
    expect(session.connected?).to be false
    expect(log.string).to include 'shutdown failed'
  end

  it 'logs an error that shutting the connection down raises' do
    connect_with_close_error(Net::SSH::Disconnect)
    allow(@connection).to receive(:shutdown!).and_raise('shutdown failed')

    expect(session.disconnect).to be true
    expect(session.connected?).to be false
    expect(log.string).to include 'shutdown failed'
  end

  it "raises a caller's timeout that arrives after another error in the shutdown" do
    connect_with_close_error(Net::SSH::Disconnect)
    allow(@connection.transport).to receive(:close).and_raise('shutdown failed')
    allow(@connection).to receive(:shutdown!).and_raise(Timeout::Error)

    expect { session.disconnect }.to raise_error(Timeout::Error)
    expect(session.connected?).to be false
  end
end
