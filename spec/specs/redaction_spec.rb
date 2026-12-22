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

    context 'when converting the value to UTF-8 would change a secret in it' do
      gbk = Encoding::GBK

      it 'replaces a secret whose first byte would join the character before it' do
        value = 'curl -u あpassword1'.dup.force_encoding(gbk)
        expect(value).to be_valid_encoding
        expect(described_class.redact(value, %w[password1])).to eq 'curl -u あ[FILTERED]'
      end

      it 'replaces a secret whose last byte would join the character after it' do
        value = 'mysql://user:hunter2あ@host'.dup.force_encoding(gbk)
        expect(value).to be_valid_encoding
        expect(described_class.redact(value, %w[hunter2あ])).to eq 'mysql://user:[FILTERED]@host'
      end

      it 'replaces a secret whose last letter would be combined with an accent after it' do
        value = "echo sample\u0301".dup.force_encoding(Encoding::UTF8_MAC)
        expect(value.encode(Encoding::UTF_8)).to eq "echo sampl\u00e9"
        expect(described_class.redact(value, %w[sample])).to eq "echo [FILTERED]\u0301"
      end

      it 'still replaces a secret that is in the encoding of the value' do
        value = 'あpassword1 '.b + 'пароль'.encode(gbk).b
        value.force_encoding(gbk)
        expect(value).to be_valid_encoding
        expect(described_class.redact(value, %w[password1 пароль])).to eq 'あ[FILTERED] [FILTERED]'
      end
    end

    it 'does not replace part of a character in converted text' do
      # © is the byte \xA9 in ISO-8859-1, and é ends with that byte in UTF-8
      value = 'café123'.encode(Encoding::ISO_8859_1)
      expect(described_class.redact(value, ['©123'])).to eq 'café123'
      expect(described_class.redact(value, ['©123'.encode(Encoding::ISO_8859_1)])).to eq 'café123'
    end

    it 'converts the text around a UTF-8 secret in another encoding' do
      value = ('echo 日本語 '.encode(Encoding::EUC_JP).b + '秘密'.b).force_encoding(Encoding::EUC_JP)
      expect(described_class.redact(value, %w[秘密])).to eq 'echo 日本語 [FILTERED]'
    end

    it 'keeps the text readable when a secret matches the last byte of a character' do
      # The full-width space ends with the byte of @ in Windows-31J
      value = "東京\u3000example.com".encode(Encoding::Windows_31J)
      expect(described_class.redact(value, %w[@example.com])).to eq "東京\uFFFD[FILTERED]"
    end

    it "replaces a secret's form without carriage returns in another encoding" do
      # The byte before the \r would join the one after it
      value = 'あpassword1'.dup.force_encoding(Encoding::GBK)
      expect(described_class.redact(value, ["あ\rpassword1"])).to eq '[FILTERED]'
    end

    it 'replaces a secret that is not the same once converted back to UTF-8' do
      expect('£'.encode(Encoding::CP950).encode(Encoding::UTF_8)).not_to eq '£'
      expect(described_class.redact('a pa£s'.encode(Encoding::CP950), %w[pa£s])).to eq 'a [FILTERED]'
    end

    it 'replaces every copy of a secret in text with a byte order mark' do
      { Encoding::UTF_16 => Encoding::UTF_16LE, Encoding::UTF_32 => Encoding::UTF_32BE }.each do |label, encoding|
        value = "\uFEFFpassword foo password".encode(encoding).force_encoding(label)
        secret = 'password'.encode(encoding)
        [secret, secret.b, 'password'].each do |given|
          expect(described_class.redact(value, [given])).to eq '[FILTERED] foo [FILTERED]'
        end
        with_mark = "\uFEFFpassword foo".encode(encoding).b
        expect(described_class.redact(value, [with_mark])).to eq '[FILTERED] password'
      end
    end

    it 'does not match a secret that has a byte order mark where the value has none' do
      # Matching it would leave the end of the other secret
      value = 'header:password'.encode(Encoding::UTF_16LE)
      secrets = ["\uFEFFheader:p", 'password'.encode(Encoding::UTF_16LE)]
      expect(described_class.redact(value, secrets)).to eq 'header:[FILTERED]'
    end

    it 'does not leave text that a later conversion would turn into a secret' do
      # Not valid EUC-JP until the UTF-8 copy of the secret is replaced
      value = ('秘密'.encode(Encoding::EUC_JP).b + ' 秘密'.b).force_encoding(Encoding::EUC_JP)
      expect(value).not_to be_valid_encoding
      expect(SSHake::Text.utf8(described_class.redact(value, %w[秘密]))).to eq '[FILTERED] [FILTERED]'
    end

    it 'replaces the UTF-8 bytes of a secret in a value labelled with another encoding' do
      value = 'a päss'.dup.force_encoding(Encoding::ISO_8859_1)
      expect(described_class.redact(value, ['päss'.encode(Encoding::ISO_8859_1)])).to eq 'a [FILTERED]'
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

    # Text in UTF-8 is matched on its bytes, and other text is converted first
    [Encoding::UTF_8, Encoding::UTF_16LE].each do |encoding|
      context "when secrets overlap in #{encoding} text" do
        {
          'replaces both' => ['a header:password123 b', %w[header:p password123], 'a [FILTERED] b'],
          'replaces every copy of one that overlaps itself' => ['x ababab y', %w[abab], 'x [FILTERED] y'],
          'replaces two joined by a third with one [FILTERED]' => ['x abcdefgh y', %w[abc cdef fgh], 'x [FILTERED] y'],
          'keeps a [FILTERED] each for two that only touch' => ['x abcdef y', %w[abc def], 'x [FILTERED][FILTERED] y']
        }.each do |name, (text, secrets, expected)|
          it name do
            expect(described_class.redact(text.encode(encoding), secrets)).to eq expected
          end
        end
      end
    end

    it 'replaces overlapping secrets in a value labelled with the wrong encoding' do
      # The first secret's first byte would join the character before it
      value = 'あheader:password1 b'.dup.force_encoding(Encoding::GBK)
      expect(described_class.redact(value, %w[header:p password1])).to eq 'あ[FILTERED] b'
    end

    # Windows-31J has two forms of Ⅰ, and only its text matches this one. The
    # bytes of 淫 end inside it, so cutting there would leave Jpassword.
    { 'valid' => ['', '∴'], 'invalid' => ["\x810".b, "\x810\x81\x88".b] }.each do |name, (prefix, first)|
      it "does not cut a character that an overlapping secret ends inside, in #{name} text" do
        value = (prefix + "\x81\x88\xFAJpassword".b).force_encoding(Encoding::Windows_31J)
        expect(value.valid_encoding?).to be(name == 'valid')
        expect(described_class.redact(value, [first, '淫', 'Ⅰpassword'])).to eq '[FILTERED]'
      end
    end

    it 'replaces all of a secret when a shorter one is one byte of a character in it' do
      # The second byte of this form of Ⅰ is J
      value = "x \xFAJpassword y".dup.force_encoding(Encoding::Windows_31J)
      expect(described_class.redact(value, %w[Ⅰpassword J])).to eq 'x [FILTERED] y'
    end

    it 'replaces all of a secret when a shorter one is a character without its last accent' do
      value = "x \u00ea\u0301password y".dup.force_encoding(Encoding::UTF8_MAC)
      expect(value.encode(Encoding::UTF_8)).to eq "x \u1ebfpassword y"
      expect(described_class.redact(value, %W[\u1ebfpassword \u00ea])).to eq 'x [FILTERED] y'
    end

    it 'keeps the text after overlapping secrets in a value labelled with the wrong encoding' do
      # The first é is also valid GBK, but the text it is in is read as UTF-8
      value = "echo startあ#{'é' * 6}あ one".dup.force_encoding(Encoding::GBK)
      expect(described_class.redact(value, %w[startあ あé])).to eq 'echo [FILTERED]éééééあ one'
    end

    it 'keeps the text after overlapping secrets that split a character' do
      # One secret ends halfway through the four bytes of the other, and the
      # last two are converted to a single U+FFFD
      value = "bb\x810\xBC7 one".dup.force_encoding(Encoding::GB18030)
      expect(described_class.redact(value, ["bb\x810".b, "\x810\xBC7".b])).to eq '[FILTERED] one'
    end

    it 'keeps the text after a character made of nine bytes that are converted together' do
      # The syllable \uac01 is three letters in UTF8-MAC
      syllable = "\u1100\u1161\u11a8"
      value = "echo #{syllable} sample\u0301 one".dup.force_encoding(Encoding::UTF8_MAC)
      expect(value.encode(Encoding::UTF_8)).to eq "echo \uac01 sampl\u00e9 one"
      expect(described_class.redact(value, %w[sample one])).to eq "echo \uac01 [FILTERED]\u0301 [FILTERED]"

      value = "echo start#{syllable} one".dup.force_encoding(Encoding::UTF8_MAC)
      expect(described_class.redact(value, %W[start t\u1100])).to eq 'echo [FILTERED] one'
    end

    it 'does not raise for an encoding that has no converter to UTF-8' do
      value = "x \xE9 y".dup.force_encoding(Encoding::Windows_1258)
      expect(described_class.redact(value, ["\xE9".b])).to eq 'x [FILTERED] y'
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
