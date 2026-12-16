# metoc examples

Worked examples for metoc: each one shows a small input with a ocsp report problem and the exact report it produces.

## Example 1

```
$ metoc sample1.txt
metoc: certificate 1: warn (ocsp report)
```

Exit status: 1.

## Example 2

```
$ metoc sample2.txt
metoc: certificate 2: ok (ocsp report)
```

Exit status: 0.

## Example 3

```
$ metoc sample3.txt
metoc: certificate 3: warn (ocsp report)
```

Exit status: 1.

