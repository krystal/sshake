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

    it 'converts a string in another encoding' do
      expect(described_class.utf8("caf\u00e9".encode(Encoding::ISO_8859_1))).to eq "caf\u00e9"
      expect(described_class.utf8('k3y'.encode(Encoding::UTF_16LE))).to eq 'k3y'
    end

    it 'reads a string that is not valid in its own encoding as UTF-8' do
      # Under LANG=C, strings read from files are labelled US-ASCII
      expect(described_class.utf8("caf\xC3\xA9".dup.force_encoding(Encoding::US_ASCII))).to eq "caf\u00e9"
    end

    it 'scrubs a string that has no converter to UTF-8' do
      result = described_class.utf8("caf\xE9".dup.force_encoding(Encoding::UTF_7))
      expect(result).to eq "caf\uFFFD"
      expect(result.encoding).to eq Encoding::UTF_8
    end

    it 'returns nil for nil' do
      expect(described_class.utf8(nil)).to be_nil
    end
  end
end
