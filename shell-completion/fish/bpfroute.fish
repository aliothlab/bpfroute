# SPDX-License-Identifier: GPL-2.0-only

complete -c bpfroute -f
complete -c bpfroute -n __fish_is_first_token -a run -d 'Route by the configuration'
complete -c bpfroute -n __fish_is_first_token -a check -d 'Check the configuration'
complete -c bpfroute -n __fish_is_first_token -a stat -d 'Show how often something went wrong'
complete -c bpfroute -n __fish_is_first_token -a flush -d 'Flush the recorded addresses and answers'
complete -c bpfroute -n __fish_is_first_token -a unload -d 'Undo everything that is left in the kernel'
complete -c bpfroute -n __fish_is_first_token -a route -d 'Show which way an address, name or URL goes'
complete -c bpfroute -n '__fish_seen_subcommand_from run check; and __fish_is_nth_token 2' -F
complete -c bpfroute -n '__fish_seen_subcommand_from route' -a '(__fish_print_hostnames)'
