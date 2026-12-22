# frozen_string_literal: true

require 'spec_helper'
require 'sshake/redaction'

describe SSHake::Redaction do
  context '.normalize' do
    it 'ignores nil and blank values and removes duplicates' do
      expect(described_class.normalize(['tok', nil, '', :tok, 'tok', 42])).to eq %w[tok 42]
    end

    it 'accepts a single value or nil' do
      expect(described_class.normalize('tok')).to eq ['tok']
      expect(described_class.normalize(nil)).to eq []
    end
  end

  context '.redact' do
    it 'replaces every secret with [FILTERED]' do
      expect(described_class.redact('a s3cr3t b s3cr3t', ['s3cr3t'])).to eq 'a [FILTERED] b [FILTERED]'
    end

    it 'replaces the longest of overlapping secrets whole' do
      expect(described_class.redact('x abcdef y abc', %w[abc abcdef])).to eq 'x [FILTERED] y [FILTERED]'
    end

    it 'does not replace inside a replacement' do
      expect(described_class.redact('a FILTER b', %w[FILTER])).to eq 'a [FILTERED] b'
    end

    it 'ignores nil and blank secrets' do
      expect(described_class.redact('unchanged', [nil, ''])).to eq 'unchanged'
    end

    it "replaces a secret's form without carriage returns" do
      expect(described_class.redact("first\nsecond", ["first\r\nsecond"])).to eq '[FILTERED]'
    end

    it 'handles binary values with a non-ASCII secret' do
      value = "\xFF\xFEpäss\xFF".b
      result = described_class.redact(value, ['päss'])
      expect(result).to eq "\xFF\xFE[FILTERED]\xFF".b
      expect(result.encoding).to eq Encoding::ASCII_8BIT
    end

    it 'keeps the encoding of the value' do
      result = described_class.redact('café päss', ['päss'])
      expect(result).to eq 'café [FILTERED]'
      expect(result.encoding).to eq Encoding::UTF_8
    end

    it 'replaces a secret given in a different encoding from the value' do
      latin1 = Encoding::ISO_8859_1
      expect(described_class.redact('a päss'.encode(latin1), ['päss'])).to eq 'a [FILTERED]'
      expect(described_class.redact('a päss'.encode(latin1), ['päss'.b])).to eq 'a [FILTERED]'
      expect(described_class.redact('a päss', ['päss'.encode(latin1)])).to eq 'a [FILTERED]'
      expect(described_class.redact('a päss'.b, ['päss'.encode(latin1)])).to eq 'a [FILTERED]'
      us_ascii = 'päss'.dup.force_encoding(Encoding::US_ASCII)
      expect(described_class.redact('a päss'.encode(latin1), [us_ascii])).to eq 'a [FILTERED]'
    end

    it 'replaces a secret that only appears once the value is converted to UTF-8' do
      # Windows-31J has two forms of this character, and encoding gives the other
      value = "a k\xFA\x4Ay".dup.force_encoding(Encoding::Windows_31J)
      secret = "k\u2160y"
      expect(value.encode(Encoding::UTF_8)).to eq "a #{secret}"
      expect(described_class.redact(value, [secret])).to eq 'a [FILTERED]'
    end

    it 'replaces a secret that holds a replacement character of its own' do
      secret = "p\u00e4\uFFFDss"
      value = "a #{secret}".encode(Encoding::UTF8_MAC)
      expect(described_class.redact(value, [secret.encode(Encoding::GB18030)])).to eq 'a [FILTERED]'
    end

    it 'replaces overlapping secrets whole in another encoding' do
      value = 'a pässword'.encode(Encoding::ISO_8859_1)
      expect(described_class.redact(value, %w[word pässword])).to eq 'a [FILTERED]'
    end

    it 'does not replace inside a replacement in another encoding' do
      value = 'é FILTER'.encode(Encoding::ISO_8859_1)
      expect(described_class.redact(value, %w[FILTER])).to eq 'é [FILTERED]'
    end

    it 'keeps the bytes of a value that is not valid in its encoding' do
      value = "\xE9\x01 tok".dup.force_encoding(Encoding::US_ASCII)
      expect(described_class.redact(value, %w[tok]).b).to eq "\xE9\x01 [FILTERED]".b
    end

    it 'gives the same text whichever encoding the secret is in' do
      first = described_class.redact('café päss'.encode(Encoding::ISO_8859_1), ['päss'])
      second = described_class.redact('café other'.encode(Encoding::ISO_8859_1), ['other'])
      expect(first).to eq 'café [FILTERED]'
      expect(second).to eq first
    end

    it 'returns a new String without changing the given one' do
      value = +'a s3cr3t'
      expect(described_class.redact(value, ['s3cr3t'])).not_to equal value
      expect(value).to eq 'a s3cr3t'

      frozen = 'plain'
      copy = described_class.redact(frozen, [])
      expect(copy).to eq 'plain'
      expect(copy).not_to equal frozen
      expect(copy).not_to be_frozen
    end

    context 'with secrets that are not valid UTF-8 text' do
      invalid_utf8 = "k\xFFey".dup.force_encoding(Encoding::UTF_8)
      utf16 = 'k3y'.encode(Encoding::UTF_16LE)

      { 'invalid UTF-8' => invalid_utf8, 'UTF-16LE' => utf16 }.each do |name, secret|
        it "matches the bytes of the #{name} secret without raising" do
          expect(described_class.redact('plain text', [secret])).to eq 'plain text'
          expect(described_class.redact("a #{secret.b} b".b, [secret])).to eq 'a [FILTERED] b'.b
        end
      end
    end

    it 'replaces a secret that starts inside a [FILTERED] already in the value' do
      expect(described_class.redact('note [FILTERED]sample', [']sample'])).to eq 'note [FILTERED[FILTERED]'
    end

    it 'returns values that are not Strings as they are' do
      expect(described_class.redact(nil, ['tok'])).to be nil
      expect(described_class.redact(42, ['42'])).to eq 42
    end
  end
end
