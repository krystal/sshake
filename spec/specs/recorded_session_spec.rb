# frozen_string_literal: true

require 'stringio'
require 'tmpdir'
require 'spec_helper'
require 'sshake/recorded_session'
require 'sshake/recorder'
require 'support/fake_ssh_connection'

describe SSHake::RecordedSession do
  subject(:recorder) { SSHake::Recorder.new('example') }
  subject(:session) { SSHake::Session.new(HOST, USER, klogger: Klogger.new(:ssh, destination: '/dev/null')) }
  subject(:recorded_session) { SSHake::RecordedSession.new(recorder, session) }

  context '#execute' do
    it 'executes a remote request if nothing is in the cache', :ssh_server do
      response = recorded_session.execute('echo Hello!')
      expect(response).to be_a SSHake::Response
      expect(response.cached?).to be false
      expect(response.stdout).to eq "Hello!\n"
    end

    it 'pulls an item from the cache if it exists' do
      response = SSHake::Response.new(cached: true)
      response.stdout = 'Hello world!'
      response.exit_code = 0
      recorder.record('echo Hello world!', response, connection: { host: HOST, user: USER, port: 22 })

      response = recorded_session.execute('echo Hello world!')
      expect(response).to be_a SSHake::Response
      expect(response.cached?).to be true
      expect(response.stdout).to eq 'Hello world!'
    end

    it 'caches and then recalls the same command', :ssh_server do
      first_response = recorded_session.execute('echo Hello there!')
      expect(first_response).to be_a SSHake::Response
      expect(first_response.stdout).to eq "Hello there!\n"
      expect(first_response.cached?).to be false

      second_response = recorded_session.execute('echo Hello there!')
      expect(second_response).to be_a SSHake::Response
      expect(second_response.stdout).to eq "Hello there!\n"
      expect(second_response.cached?).to be true
    end
  end
end

describe SSHake::RecordedSession, 'without a server' do
  subject(:recorded_session) { described_class.new(recorder, session) }

  let(:klogger) { Klogger.new(:ssh, destination: '/dev/null') }
  let(:session) { SSHake::Session.new('host.example.com', 'user', klogger: klogger) }
  let(:recorder) { SSHake::Recorder.new('example') }
  let(:connection) { fake.new([-> (ch) { ch.do_extended_data(1, 'denied') }, fake.exit_status(1)]) }
  let(:fake) { SSHakeSpecSupport::FakeSSHConnection }

  before { allow(Net::SSH).to receive(:start).and_return(connection) }

  context 'when a command fails' do
    it 'records the failure before raising it, then raises it again without the server' do
      recorded_session.raise_on_error = true

      cached = Array.new(2) do
        error = nil
        expect { recorded_session.execute('login s3cr3t-token', redact: 's3cr3t-token') }
          .to raise_error(SSHake::ExecutionError) { |e| error = e }
        expect(error.message).to eq 'Failed to execute command: login [FILTERED] (stderr: denied) (exit code: 1)'
        expect(error.response.command).to eq 'login [FILTERED]'
        error.response.cached?
      end

      expect(cached).to eq [false, true]
      expect(connection.sent_commands).to eq ['login s3cr3t-token']
      expect(recorder.cache['login [FILTERED]'].size).to eq 1
    end

    it 'raises new and replayed failures when only the command is set to' do
      2.times do
        expect { recorded_session.execute('false', raise_on_error: true) }.to raise_error(SSHake::ExecutionError)
      end

      expect(connection.sent_commands).to eq ['false']
      expect(recorder.cache['false'].map { |entry| entry[:options] }).to eq [{ timeout: 60, raise_on_error: true }]
    end

    it 'returns new and replayed failures when the command turns raise_on_error off' do
      recorded_session.raise_on_error = true

      responses = Array.new(2) { recorded_session.execute('false', raise_on_error: false) }
      expect(responses.map(&:exit_code)).to eq [1, 1]
      expect(responses.map(&:cached?)).to eq [false, true]
    end

    it "does not record an error raised by a callback's own command as the command's response" do
      outer = fake.new([-> (ch) { ch.do_data('output') }, fake.exit_status(0)])
      allow(Net::SSH).to receive(:start).and_return(outer, connection)
      other_session = SSHake::Session.new('other.example.com', 'user', klogger: klogger)

      expect do
        recorded_session.execute('outer', stdout: proc { other_session.execute('inner', raise_on_error: true) })
      end.to raise_error(SSHake::ExecutionError, /command: inner /)
      expect(recorder.cache).to be_empty
    end

    it 'saves the failure to an existing recording file, and raises it when loaded again' do
      Dir.mktmpdir do |save_root|
        allow(SSHake::Recorder).to receive(:save_root).and_return(save_root)
        File.write(File.join(save_root, 'example.yml'), <<~YAML)
          ---
          whoami:
          - :connection:
              :host: host.example.com
              :user: user
              :port: 22
            :options:
              :timeout: 60
            :response:
              :stdout: recorded
              :stderr: ''
              :exit_code: 0
              :start_time: 1605865330
              :finish_time: 1605865330
        YAML

        recorder.load
        session.raise_on_error = true
        expect { recorded_session.execute('false') }.to raise_error(SSHake::ExecutionError)

        reloaded = SSHake::Recorder.new('example')
        reloaded.load
        replay_session = described_class.new(reloaded, session)
        expect { replay_session.execute('false') }.to raise_error(SSHake::ExecutionError, /command: false /)
        expect(replay_session.execute('whoami').stdout).to eq 'recorded'
        expect(connection.sent_commands).to eq ['false']
      end
    end
  end

  context 'when an output callback changes the options' do
    let(:log) { StringIO.new }
    let(:klogger) { Klogger.new(:ssh, destination: log) }
    let(:connection) do
      fake.new([
                 -> (ch) { ch.do_data('first') },
                 -> (ch) { ch.do_data('s3cr3t-token') },
                 -> (ch) { ch.do_extended_data(1, 's3cr3t-token') },
                 fake.exit_status(1)
               ])
    end

    {
      'redact' => -> (options) { options.redact 's3cr3t-token' },
      'dont_log_output' => :dont_log_output.to_proc
    }.each do |name, change|
      it "applies #{name} to the rest of the output" do
        recorded_session.execute('login') { |r| r.stdout { change.call(r) } }
        expect(log.string).to include('Executing command')
        expect(log.string).not_to include('s3cr3t-token')
      end
    end

    it 'applies raise_on_error to the command' do
      expect { recorded_session.execute('login') { |r| r.stdout { r.raise_on_error } } }
        .to raise_error(SSHake::ExecutionError)
      expect(recorder.cache['login'].size).to eq 1
    end
  end

  context 'when used in place of the wrapped session' do
    it 'connects and disconnects the wrapped session' do
      [:disconnect, :kill!].each do |method|
        recorded_session.connect
        expect([recorded_session, session]).to all(be_connected)
        recorded_session.public_send(method)
        expect(recorded_session.connected?).to be false
        expect(session.connected?).to be false
        expect(connection.shut_down?).to be(method == :kill!)
      end
    end

    it 'does nothing on disconnect and kill! without a connection' do
      expect(recorded_session.disconnect).to be false
      expect(recorded_session.kill!).to be nil
    end

    it 'has the same id and connection details' do
      expect(recorded_session).to have_attributes(id: session.id, host: 'host.example.com', user: 'user', port: 22)
    end

    it 'shares its settings with the wrapped session' do
      expect(recorded_session.klogger).to be klogger

      recorded_session.klogger = nil
      recorded_session.raise_on_error = true
      expect(session).to have_attributes(klogger: nil, raise_on_error: true)

      session.klogger = klogger
      session.raise_on_error = false
      expect(recorded_session).to have_attributes(klogger: klogger, raise_on_error: false)
    end

    it 'gives a klogger option to the wrapped session' do
      other_klogger = Klogger.new(:ssh, destination: '/dev/null')
      described_class.new(recorder, session, klogger: other_klogger)
      expect(session.klogger).to be other_klogger
    end
  end
end
