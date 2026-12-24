require "./spec_helper"
require "file_utils"

private def run_scp(arguments : Array(String), input : String | Bytes) : {Int32, String, String}
  output, error = IO::Memory.new, IO::Memory.new
  status = Ciphr::SSHD::SCP.new(arguments, IO::Memory.new(input), output, error).run
  {status, output.to_s, error.to_s}
end

private def with_directory(&)
  directory = File.tempname
  Dir.mkdir(directory)
  yield directory
ensure
  FileUtils.rm_rf(directory) if directory
end

describe Ciphr::SSHD::SCP do
  it "receives a file" do
    with_directory do |directory|
      File.write("#{directory}/a", "something longer")
      status, output, _ = run_scp(["-t", "--", "#{directory}/a"], "C0640 5 ignored\nhello\0")
      {status, output}.should eq({0, "\0\0\0"})
      File.read("#{directory}/a").should eq "hello"

      run_scp(["-p", "-t", directory], "T2000000 0 1000000 0\nC0604 2 b c\nhi\0")[0].should eq 0
      info = File.info("#{directory}/b c")
      {info.size, info.permissions.value, info.modification_time.to_unix}.should eq({2, 0o604, 2_000_000})
    end
  end

  it "receives directories" do
    with_directory do |directory|
      input = "D0555 0 top\nC0644 1 a\nA\0D0755 0 sub\nC0644 1 b\nB\0E\nE\nC0644 1 c\nC\0"
      run_scp(["-r", "-t", directory], input).should eq({0, "\0" * 11, ""})
      File.read("#{directory}/top/a").should eq "A"
      File.read("#{directory}/top/sub/b").should eq "B"
      File.read("#{directory}/c").should eq "C"
      File.info("#{directory}/top").permissions.value.should eq 0o555
      File.chmod("#{directory}/top", 0o755)
    end
  end

  it "refuses names outside of the target" do
    with_directory do |directory|
      Dir.mkdir("#{directory}/in")
      {"../x", "..", ".", "/x", "a/b"}.each do |name|
        {"C0644 1 #{name}\nA\0", "D0755 0 #{name}\nE\n"}.each do |input|
          status, output, _ = run_scp(["-r", "-t", "#{directory}/in"], input)
          status.should eq 1
          output.should contain "unexpected file name"
        end
      end
      Dir.children(directory).should eq ["in"]
      Dir.empty?("#{directory}/in").should be_true
    end
  end

  it "reports errors while receiving" do
    with_directory do |directory|
      run_scp(["-t", "#{directory}/no/file"], "C0644 1 a\nA\0")[1].should start_with "\0\u0001scp: "
      run_scp(["-d", "-t", "#{directory}/no"], "")[0].should eq 1
      run_scp(["-t", directory], "D0755 0 a\n")[1].should contain "without -r"
      run_scp(["-t", directory], "C0644 99999999999999999999 a\n")[0].should eq 1
      run_scp(["-t", directory], "C0644 10 a\nshort")[0].should eq 1
      run_scp(["-t", directory], "nonsense\n")[0].should eq 1
    end
  end

  it "sends files and directories" do
    with_directory do |directory|
      File.write("#{directory}/a", "hello", perm: 0o640)
      File.utime(Time.unix(1000), Time.unix(2000), "#{directory}/a")
      run_scp(["-f", "#{directory}/a"], "\0" * 3).should eq({0, "C0640 5 a\nhello\0", ""})
      run_scp(["-p", "-f", "#{directory}/a"], "\0" * 4)[1].should match /\AT2000 0 \d+ 0\nC0640 5 a\nhello\0\z/

      File.chmod(directory, 0o755)
      name = File.basename(directory)
      run_scp(["-r", "-f", directory], "\0" * 5).should eq({0, "D0755 0 #{name}\nC0640 5 a\nhello\0E\n", ""})
      run_scp(["-f", directory], "\0")[1].should contain "not a regular file"

      status, output, _ = run_scp(["-f", "#{directory}/no", "#{directory}/a"], "\0" * 4)
      status.should eq 1
      output.should match /\A\x01scp: .*\nC0640 5 a\nhello\0\z/
    end
  end
end
