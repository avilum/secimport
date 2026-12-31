/* Summarize syscall entry counts for the command passed with dtrace -c. */
#pragma D option quiet

syscall:::entry
/pid == $target/
{
    @calls[probefunc] = count();
}

END
{
    printa("%-32s %@d\n", @calls);
}
