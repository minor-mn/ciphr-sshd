require "../src/ciphr-sshd"
require "../src/ciphr-sshd/login"

# The specs start themselves again to become a shell. This comes before
# requiring "spec", which reads the arguments.
Ciphr::SSHD::Login.init

require "spec"
require "./support/*"
