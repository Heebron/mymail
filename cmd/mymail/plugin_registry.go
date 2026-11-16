package main

import "mymail/plugins"

type plugin struct {
	name     string
	procesor plugins.Processor
}

func RegisterPlugin(name string, p plugins.Processor) {

}
