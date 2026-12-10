package os400

// The OpenSSH host keys ssh-keygen -A made when 5733-SC1 was installed.
// The public halves end in "qsecofr@<host>", the host appended at seed time.
var hostKeys = []struct{ name, private, public string }{
	{
		name: "rsa",
		private: "" +
			"-----BEGIN OPENSSH PRIVATE KEY-----\n" +
			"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\n" +
			"-----END OPENSSH PRIVATE KEY-----\n",
		public: "" +
			"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQC3rdaU+GVrO35Usdcnj2/q2cOnQ91STJCXaIKBNErnCFqqPwrwDVUg6ct7Oh/V" +
			"sJ65iq+MokmR3rH9iSQCyMpOGOvsCN9cDHiubVCV+eZdo7LwUpVigSGTaJaARGDsljHrCflhbOOvDcpThK/GZjdca+Eh27SKtZfE" +
			"IZwINf6sfDWsqD9iP9ykLmOke7FDhP5mQEvmMFMbC6fG8YDK7+/7a9Ed1Djn5ZienuFe6F9+NBRXtjlsG+99cdKjkWlBGHKvuFR1" +
			"fm6F0pMKZUn2N2cgkIxJ4s6lNEmqmuufoxFbu7AvLEw8Kylqk2PPSJ48c5Ku5uy2tHiv/LLrlznnKgAHU0iWPqlYGM7F1GKS65op" +
			"Q5QFqYlWm2aQ/jlKrkaNbC1ZNhaI/MOmQWJcUniQhH4G9sxkJwtIMaifQFUiXHPlBRtfIrVE9SB/852ymjm0OrPY0fupSTlaE+yr" +
			"vuYj9t8ECYnRi6wyP6nmMklxc+gwX1c2enLkyfLvewQvsOJqjQE=",
	},
	{
		name: "ecdsa",
		private: "" +
			"-----BEGIN OPENSSH PRIVATE KEY-----\n" +
			"b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAaAAAABNl\n" +
			"Y2RzYS1zaGEyLW5pc3RwMjU2AAAACG5pc3RwMjU2AAAAQQQSuYwtMxfSituazwRE\n" +
			"PI1dAHAZ/jJJZO4qXxWi15AjquVjmKg7n3z2sY2nxNDHewB2AxeSGpK+yC31Wnlf\n" +
			"K8TSAAAAqNodytLaHcrSAAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAy\n" +
			"NTYAAABBBBK5jC0zF9KK25rPBEQ8jV0AcBn+Mklk7ipfFaLXkCOq5WOYqDuffPax\n" +
			"jafE0Md7AHYDF5Iakr7ILfVaeV8rxNIAAAAhAPK+naTAF1XfCYSsfW7f7kHgTGPf\n" +
			"3fVjjHDjwbKRRKgrAAAAD3FzZWNvZnJAZ2xpc3ByZA==\n" +
			"-----END OPENSSH PRIVATE KEY-----\n",
		public: "" +
			"ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBBK5jC0zF9KK25rPBEQ8jV0AcBn+" +
			"Mklk7ipfFaLXkCOq5WOYqDuffPaxjafE0Md7AHYDF5Iakr7ILfVaeV8rxNI=",
	},
	{
		name: "ed25519",
		private: "" +
			"-----BEGIN OPENSSH PRIVATE KEY-----\n" +
			"b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtz\n" +
			"c2gtZWQyNTUxOQAAACBCXFjTLS1164P/cEwPbq7w5WF89iZ/WyWslR19y08EDQAA\n" +
			"AJg3cisGN3IrBgAAAAtzc2gtZWQyNTUxOQAAACBCXFjTLS1164P/cEwPbq7w5WF8\n" +
			"9iZ/WyWslR19y08EDQAAAEBT58/L1jUbSAsnkCenDzB46nTI/6iHn6+8uw+kC/tI\n" +
			"HUJcWNMtLXXrg/9wTA9urvDlYXz2Jn9bJayVHX3LTwQNAAAAD3FzZWNvZnJAZ2xp\n" +
			"c3ByZAECAwQFBg==\n" +
			"-----END OPENSSH PRIVATE KEY-----\n",
		public: "" +
			"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEJcWNMtLXXrg/9wTA9urvDlYXz2Jn9bJayVHX3LTwQN",
	},
}
