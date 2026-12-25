package option

// OutboundReferences are references to the outbounds with these tags.
func OutboundReferences(tags ...string) []OutboundReference {
	references := make([]OutboundReference, len(tags))
	for i, tag := range tags {
		references[i].Tag = tag
	}
	return references
}

// OutboundTags are the tags of the outbounds referred to.
func OutboundTags(references []OutboundReference) []string {
	tags := make([]string, len(references))
	for i, reference := range references {
		tags[i] = reference.Tag
	}
	return tags
}
