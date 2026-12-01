# Ghidra scripts

This is a unified and somewhat cleaned up/generalized set of java files I use with ghidra. Most of these are pretty horrific to read. I will not apologize for that. These have mostly been used for binary diffing / patch analysis. 

The goal of most of the files is to filter out the immense amount of compiler noise and address shifts that come with patch diffing. Blah blah blah I can do a lot of high level cleaning but that might miss something funny like an off by one bug being fixed. 


## Important Notes

Keep `generaldiff/` next to the scripts. That's the even less readable shared package. Add this folder to Ghidra's Script Manager if it doesn't already show up. Or don't idc. 

The Java scripts use Ghidra's bundled Gson and Java APIs. They have been tested with Ghidra 12.1.2 and JDK 25. 

The Bash runner also needs Python 3.8 or newer for its output checks. Supposedly. 