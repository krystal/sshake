# SSHake 🍼

SSHake is a library to help run commands on SSH servers. It's a wrapper around the net/ssh gem and provide additional functionality and simplity.

## Usage

```ruby
# Create a new session by providing the connection options.
# The same options as supported by net/ssh.
session = SSHake::Session.create("myserver.domain.com")

# Execute a command
result = session.execute('whoami') do |r|
  # Set the maximum execution time for this command.
  # If it exceeds this, the channel will be closed and will
  # reconnect to continue further commands in the session.
  # By default all commands will run for 1 minute maximum.
  r.timeout = 30

  # Specify that you wish for an exception to be raised
  # if the command experiences an error.
  r.raise_on_error

  # Specify to run the command as sudo You can optionally
  # provide the user and password (if required). If no
  # user is provided, it will be executed as root.
  r.sudo
  r.sudo password: "some password"
  r.sudo user: "mike"
  r.sudo user: "sarah", password: "sarah's password"

  # Specify data to send to stdin for this command
  r.stdin "Something to pass to STDIN"

  # Will receive any data received from stdout or stderr
  r.stdout { |result| puts result }
  r.stderr { |result| puts result }

  # Replace these values with [FILTERED] wherever SSHake logs, raises or
  # records this command. The command sent to the server is unchanged.
  # Can be called more than once. See "Keeping secrets out of logs".
  r.redact "s3cr3t-token", other_secret

  # Leave this command's output out of the log
  r.dont_log_output
end

# You can do things with the result as normal.
result.success?     # => Boolean (true only for exit status 0 with no signal)
result.timeout?     # => Boolean (was this a timeout?)
result.exit_code    # => Integer (-255 on timeout), or nil if the server sent no exit status
result.exit_signal  # => String, the signal that ended the command (e.g. "KILL"), or nil
result.stdout       # => String
result.stderr       # => String

# A command ended by a signal has its signal name in exit_signal. Its
# exit_code is nil unless the server also sent an exit status, or the
# command then timed out (-255). If the channel closes without an exit
# status or a signal, both are nil. In all of these cases the command is
# not successful and will raise an error when raise_on_error is set, so
# check success? rather than exit_code.

# You don't have to pass a block to `execute`. All the options can be
# passed as a hash to the execute method.
session.execute("whoami", :sudo => true, :raise_on_error => true)
session.execute("login --token s3cr3t-token", :redact => ["s3cr3t-token"])
session.execute("cat key.pem", :log_output => false)

# You can also pass pre-made execution options to the command.
execution_options = SSHake::ExecutionOptions.new do |r|
  r.sudo
  r.raise_on_error
end
result = session.execute("whoami", execution_options)

# The connection to the server will be established when the
# first command is executed. You can forcefully connect to the
# server by running connect.
session.connect

# You should disconnect when you're finished. This waits at most
# 5 seconds for the connection to close, then shuts it down.
session.disconnect

# You can, if you wish, provide a series of sudo passwords to
# the session which will be used whenever sudo is specified
# without a password.
session.add_sudo_password "root", "some password"

# For logging purposes, you can provide a logger to your session.
# This should be an instance of a klogger logger or a something which
# implementes its interface.
session.klogger = Klogger.new(:ssh)

# You can also set a global logger if you prefer
SSHake::Session.klogger = Klogger.new.new(:ssh, destination: "log/ssh.log")

# You can write data easily too. The 'write_data' method can receive
# execution options in the same way as any execute command.
session.write_data("/etc/example", "my example data")

# The data is uploaded to an owner-only (0600) file in a new temporary
# directory that only the SSH user can enter, which is then moved into
# place (with sudo, if given). The written file keeps that 0600 mode
# unless you set a `file_mode`, which is applied to the file before it
# is moved, while it is still in the private directory. The mode must
# let the owner read the file (include 0400).
session.write_data("/etc/example", "my example data", sudo: true, file_mode: 0o644)
session.write_data("/etc/example", "my example data") do |r|
  r.sudo
  r.file_mode 0o644
end
```

### Interruptions and threads

If something outside SSHake interrupts a command or `write_data`, such as your own `Timeout.timeout` around the call, SSHake may close the connection, as it can't know whether the connection is still usable. The next command then connects again. Code that uses `session.session` directly, such as for port forwarding, loses that connection. An error raised by a `stdout` or `stderr` callback doesn't normally close it.

SSHake can't see when a callback uses `session.session` directly, so it doesn't notice if that use is interrupted. Call `session.kill!` afterwards if it may have been. If it was closing the connection, the process of a `ProxyCommand` may keep running.

If your own `Timeout.timeout(5)` ends `disconnect`, its `Timeout::Error` is raised. With your own `StandardError` class that isn't a `Timeout::Error`, as in `Timeout.timeout(5, SomeError)`, the error is only logged, as SSHake can't tell it from a failure to close the connection.

A callback can run another command on the same session. Otherwise, use a session for one thing at a time: overlapping use of one session from several threads or fibers isn't supported. Give each its own session instead.

## Installation

To install SSHake, you just need to include it in your bundle.

```ruby
gem 'sshake', '~> 1.0'
```

## Logging

SSHake uses the [Klogger](https://github.com/krystal/klogger) gem to handle structured logging of commands. You can provide your destination for these logs by providing a suitable value to the `destination` argument when initialising a logger. By default, the logger will log to STDOUT.

Note: this is a breaking change between v1 and v2 of SSHake. In v1 the logger was a simple plain Ruby logger.

Logged commands and output are UTF-8 copies. Command output arrives as raw bytes, so each sequence of bytes in it that isn't valid UTF-8, such as Latin-1 output, appears as U+FFFD (`�`). A command string in another encoding, such as ISO-8859-1, is converted to UTF-8. A multibyte character split across two chunks of output also shows as U+FFFD in the log. Only the logged copies are converted: the `stdout` and `stderr` callbacks get the original bytes, and so do `response.stdout` and `response.stderr`, apart from the carriage returns SSHake has always removed from `response.stderr`. If the logger raises while SSHake logs a line, for example because one of the logger's own tags can't be formatted, SSHake reports the error with `warn` and the command carries on. The same happens to a `StandardError` raised into a log call from elsewhere, such as by `Thread#raise` or `Timeout.timeout(5, SomeError)`, as SSHake can't tell it from a logger error. To limit how long a command runs, use the `timeout` option, which SSHake never mistakes for a logger error.

### Keeping secrets out of logs

When a command carries a secret, pass it to `redact` (`r.redact` in the block, or `:redact` in the hash) and SSHake replaces it with `[FILTERED]` in:

- the `Executing command` log line;
- the signal name and error message in the `Exited` log line for a command ended by a signal;
- `response.command`, where SSHake sets it (responses replayed from a recording or made by a mock carry no command);
- the `SSHake::ExecutionError` message (the command, stderr and exit signal);
- the error raised when the server refuses to run the command;
- the `SSHake::Mock::UnsupportedCommandError` message;
- everything the recorder saves (see below).

The secret is not removed from:

- the command sent to the server;
- `response.stdout`, `response.stderr` and `response.exit_signal`, including those of `ExecutionError#response`;
- the data given to the `stdout` and `stderr` callbacks;
- `environment.command` and `executed_commands` on a `SSHake::Mock::Session`, so tests can check what would have been sent.

When `redact` values are given, the command's output is not logged at all. Output arrives in arbitrary chunks, so a secret split across two chunks could not be matched. `log_output: false` (or `r.dont_log_output`) leaves output out of the log without redacting anything, for commands whose output is sensitive in itself, such as `cat key.pem`.

Only exact values are matched, along with each value's form without carriage returns, since SSHake strips them from stderr, and its text in UTF-8, since SSHake converts what it logs and raises to UTF-8. A secret that appears in another form, such as URL-encoded, base64-encoded or wrapped across lines, is not replaced, which matters for the stderr shown in an `ExecutionError` message. SSHake stores the exit signal name as UTF-8 text, with U+FFFD for bytes that aren't valid UTF-8, so in the `ExecutionError` message and in recordings a value that isn't valid UTF-8 is matched in that form; the log line matches the bytes the server sent. `nil` and empty values are ignored, so an unset secret doesn't redact everything. Values that overlap in the text are replaced together by one `[FILTERED]`.

`ExecutionOptions#redact(string)` returns a copy of a string with the options' redactions replaced, if you log anything about the command yourself.

When recording, the saved command, output, exit signal, sudo user and password, and connection details all have the values redacted, and so does stdin before its digest is taken. A replayed response therefore has `[FILTERED]` where the secret was in its output, and a recording made with one secret value replays for the same command run with another, as long as that value is redacted too and neither value also occurs elsewhere in what the recording is matched on: the rest of the command (including the `sudo` prefix SSHake adds), its options, stdin or the connection details. `log_output: false` does not affect recordings: output is saved in full unless the values in it are also passed to `redact`. Adding `redact` to a command that already has a recording changes what the recording is matched on, so record that command again.

## Testing

### Recording Sessions

SSHake includes support for recording SSH sessions and allowing them to be replayed in subsequent runs. This is very useful when running integration tests and you don't want to always talk to a live backend. The following example describes how to use this feature:

```ruby
# Start by requiring the recording framework
require 'sshake/recording'

# Set the path that you wish to save your recordings. This directory
# will be created if it doesn't exist.
SSHake::Recorder.save_root = '{root}/spec/recordings'

# You need to put all the work you wish to cache in a block. All sessions
# created through SSHake while within this block will be recorded or replayed
# as appropriate.
SSHake.record "name_of_set" do

  # Create a session as normal (note use of create rather than new)
  session = SSHake::Session.create('server.example.com', 'dave', port: 2345)

  # When you run commands on this session, if it has not been run before,
  # the connection to the backend host will happen as normal. The response from
  # that call will then be saved and any future command with the same command,
  # command options & connection details (host, user & port only) will be returned
  # from the cache.
  response = session.execute('whoami')

  # You can check to see whether a response has come from the cache or not
  response.cached? # => false

  # A subsequent run in the same block will also return from the cache.
  response = session.execute('whoami')
  response.cached? # => true
end
```

A few notes about this:

- YAML files containing the cached data will be saved to disk after each command is
  recorded. If you wish to clear the cache, just delete the appropriate file. Files
  are named based on the name of the block.

- You cannot nest `SSHake.record` blocks.

- If you don't specify a `save_root`, the caching will only last for the duration of
  the `record` block.

### Mocking

SSHake include a mock session object which can be used when testing to provide standard responses for commands which you wish to run.

```ruby
# Create a new mock session object session
session = SSHake::Mock::Session.new

# Add a command which is now supported by the session. Any command
# which is executed and doesn't match a command here will raise an
# error. There is no need to start or end the regext with /A or /z
# as these are implied.
session.command_set.add /useradd (\w+)/ do |response, env|
  if env.captures[0].length >= 10
    response.stderr = "error: username is too long. Must be less than 10 characters."
    response.exit_code = 1
  elsif username == 'timeout'
    response.timeout
  else
    response.stdout = "Hello #{env.captures[0]}!"
  end
end

# You can then execute this in the same way as any command
response = session.execute("useradd adam")
response.stdout #=> "Hello adam!"

# In addition to this, you can also share information between different
# commands on the same session using the environment store hash.
session.command_set.add /mkdir ([\w\/]+)/ do |response, env|
  env.store[:made_directories] ||= []
  env.store[:made_directories] << env.captures[0]
end

session.command_set.add /ls ([\w\/]+)/ do |response, env|
  if env.store[:made_directories] && env.store[:made_directories].include(env.captures[0])
    response.stdout = "file1.txt   file2.txt   file3.txt"
  else
    response.stderr = "No directory at #{env.captures[0]}"
    response.exit_code = 2
  end
end

session.execute("ls /etc/example").stderr #=> "No directory at /etc/example"
session.execute("mkdir /etc/example")
session.execute("ls /etc/example").stdout #=> "file1.txt [...]"

# Mocked commands exit with 0 unless they say otherwise. To simulate a
# command killed by a signal, set the exit signal. The exit code becomes nil
# and the response is not successful.
session.command_set.add /sleep \d+/ do |response, env|
  response.exit_signal = "KILL"
end

response = session.execute("sleep 60")
response.success?  #=> false
response.exit_code #=> nil
```

## Development

Run the specs with `bundle exec rspec`. Specs tagged `:ssh_server` connect to a real SSH server, and they are skipped unless `HOST` names one. Those specs create and delete files under `/tmp` on that server, so use a disposable or test-only server. Set `HOST` (and optionally `USER`) to run them:

```
HOST=ssh.example.com bundle exec rspec
```

The repository's other tools are managed with [mise](https://mise.jdx.dev). `mise run lint` runs RuboCop, plus actionlint, pinact and zizmor against the GitHub Actions workflow, and `mise run test` runs the specs.

Releases are automated. [release-please](https://github.com/googleapis/release-please) opens a release pull request from the Conventional Commits on `main`. Merging it tags the release, and CI publishes the gem to RubyGems.org through trusted publishing.
