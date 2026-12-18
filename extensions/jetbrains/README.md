# AgentGuard Checkpoints for JetBrains

This experimental Tools menu action reads checkpoint history and previews a numbered checkpoint. It runs the CLI in the background and displays plain text. It cannot apply a rewind.

Set `AGENTGUARD_CLI` to the absolute path of the 0.1.4 binary before starting the IDE. Load the local JAR from disk in a test profile, open a project and select **Tools → AgentGuard Checkpoints**. Leave the prompt blank for history or enter a checkpoint number for a preview. Only saved files are compared.

## Build and test

From the repository root, put IntelliJ Platform 243.21565.193 modules `core`, `core-ui`, `editor`, `extensions`, `ide`, `ide-core`, `util`, `util-base` and `util-rt` plus JetBrains annotations 24.1.0 in a dedicated SDK directory. Set `IJ_LIB` to that directory. Use a JDK targeting Java 21.

```powershell
javac -encoding UTF-8 --release 21 -proc:none -cp "$env:IJ_LIB/*" -d tmp/ij-classes extensions/jetbrains/*.java
jar --create --file tmp/agentguard-jetbrains-0.1.4.jar -C tmp/ij-classes agentguard -C extensions/jetbrains META-INF
javac -cp tmp/agentguard-jetbrains-0.1.4.jar -d tmp/ij-tests extensions/jetbrains/test/PreviewSmoke.java
java -cp "tmp/agentguard-jetbrains-0.1.4.jar;tmp/ij-tests" agentguard.PreviewSmoke $workspace
```

The smoke test expects an absolute workspace path with at least one session start checkpoint in the selected AgentGuard data directory. It exercises the CLI bridge. Loading the action inside an IDE still needs a separate test.
