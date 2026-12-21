# frozen_string_literal: true

require 'spec_helper'
require 'sshake/text'

describe SSHake::Text do
  context '.utf8' do
    it 'returns a scrubbed UTF-8 copy without changing the given value' do
      value = "caf\xE9".b.freeze
      result = described_class.utf8(value)
      expect(result).to eq "caf\uFFFD"
      expect(result.encoding).to eq Encoding::UTF_8
      expect(value.encoding).to eq Encoding::BINARY
      expect(value.bytes).to eq "caf\xE9".b.bytes
    end

    it 'returns a new String for valid text' do
      value = 'plain'
      expect(described_class.utf8(value)).to eq 'plain'
      expect(described_class.utf8(value)).not_to equal value
    end

    it 'returns nil for nil' do
      expect(described_class.utf8(nil)).to be_nil
    end
  end
end
