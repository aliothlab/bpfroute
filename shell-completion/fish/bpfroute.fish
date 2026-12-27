# SPDX-License-Identifier: GPL-2.0-or-later

complete -c bpfroute -f
complete -c bpfroute -n __fish_is_first_token -a run -d 'Run the daemon'
complete -c bpfroute -n __fish_is_first_token -a check -d 'Check the configuration'
complete -c bpfroute -n __fish_is_first_token -a stat -d 'Show the failure counters'
complete -c bpfroute -n __fish_is_first_token -a flush -d 'Clear the recorded addresses and cached answers'
complete -c bpfroute -n __fish_is_first_token -a route -d 'Show the outbound of an address, name or URL'
complete -c bpfroute -n '__fish_seen_subcommand_from run check; and __fish_is_nth_token 2' -F
complete -c bpfroute -n '__fish_seen_subcommand_from route' -a '(__fish_print_hostnames)'
