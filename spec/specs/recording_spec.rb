# frozen_string_literal: true

require 'spec_helper'
require 'sshake/recording'
require 'sshake/session'

describe SSHake do
  context '.record' do
    it 'executes the given block' do
      called = false
      SSHake.record('example') { called = true }
      expect(called).to be true
    end

    it 'raises an error if another recorder is set up' do
      expect do
        SSHake.record('example') { SSHake.record('example2') { true } }
      end.to raise_error SSHake::NestedRecordingsUnsupportedError
    end
  end

  context 'Session.create' do
    it 'returns a recorded session when invoked within a record block' do
      SSHake.record('example') do
        session = SSHake::Session.create(HOST)
        expect(session).to be_a SSHake::RecordedSession
        expect(session.session).to be_a SSHake::Session
      end
    end

    it 'returns a normal session when invoked outside of a record block' do
      expect(SSHake::Session.create(HOST)).to be_a SSHake::Session
    end

    it 'takes the same arguments as Session.new', :aggregate_failures do
      klogger = Klogger.new(:ssh, destination: '/dev/null')
      [
        [['host.example.com', 'dave'], { port: 2345, klogger: klogger }],
        [['host.example.com'], { port: 2345 }]
      ].each do |args, options|
        expected = SSHake::Session.new(*args, **options)
        recorded = SSHake.record('example') { SSHake::Session.create(*args, **options) }

        [SSHake::Session.create(*args, **options), recorded].each do |session|
          expect(session).to have_attributes(
            host: 'host.example.com', user: expected.user, port: 2345, klogger: expected.klogger
          )
        end
      end
    end
  end
end
